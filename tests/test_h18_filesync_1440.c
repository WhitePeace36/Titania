/* Regression test for Bug Hunt 18 (file.cpp / sync.cpp):
 *  - OVA-4  (src/file.cpp): overlapped WriteFile on a directory resets ov->hEvent (Win11 26100 sweep379:2)
 *  - OVL-12 (src/file.cpp): unbuffered misaligned ReadFile/WriteFile leaves ov->hEvent untouched (Win11 26100 sweep371:81-92)
 *  - H18D-9 (src/file.cpp): GetVolumePathNameW / GetVolumeNameForVolumeMountPointW / SetVolumeMountPointW
 *                           on long (>1040 WCHAR) paths (remove MAX_PATH*4 stack buffer limits)
 *  - H18D-2 (src/sync.cpp): SRW_WBARRIER must preserve SRW_SWAIT invariant (no deadlock when spinning writer
 *                           is suspended/terminated/preempted) and TryAcquireSRWLockShared must not reject SRW_SWAIT
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { \
    printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); \
    InterlockedIncrement(&fails); \
} } while (0)

/* ---- 1. OVA-4 & OVL-12 (overlapped folder WriteFile & unbuffered misaligned ReadFile/WriteFile) ---- */
static void test_overlapped_file_events(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH + 64], fpath[MAX_PATH + 96];
    DWORD tl = GetTempPathW(MAX_PATH, tmp);
    CHECK(tl > 0 && tl < MAX_PATH);
    swprintf(dir, MAX_PATH + 64, L"%sh18_ovl_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));
    swprintf(fpath, MAX_PATH + 96, L"%s\\data.bin", dir);

    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL);

    /* OVA-4: overlapped WriteFile on directory -> FALSE, ERROR_INVALID_FUNCTION (1), Internal=0x103, event RESET */
    HANDLE hdir = CreateFileW(dir, GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE);
    if (hdir != INVALID_HANDLE_VALUE) {
        char buf[16] = "hello";
        DWORD n = 99;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.Internal = 0x12345678u;
        ov.InternalHigh = 0x12345679u;
        ov.hEvent = ev;
        CHECK(SetEvent(ev));
        SetLastError(0);
        BOOL ok = WriteFile(hdir, buf, 4, &n, &ov);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_FUNCTION);
        CHECK(n == 0);
        CHECK((DWORD)ov.Internal == 0x103u);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT); /* OVA-4: Win11 resets event */

        /* Verify ReadFile on directory still pends and completes with ERROR_INVALID_FUNCTION + event set */
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        CHECK(ResetEvent(ev));
        SetLastError(0);
        ok = ReadFile(hdir, buf, 4, &n, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0);
        SetLastError(0);
        CHECK(!GetOverlappedResult(hdir, &ov, &n, TRUE) && GetLastError() == ERROR_INVALID_FUNCTION);
        CHECK((DWORD)ov.Internal == 0xC0000010u);
        CloseHandle(hdir);
    }

    /* OVL-12: unbuffered misaligned ReadFile/WriteFile -> FALSE, ERROR_INVALID_PARAMETER (87),
     * Internal=0x103, event UNTOUCHED (signaled stays signaled; reset stays reset). */
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        char *abuf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(abuf != NULL);
        if (abuf) {
            memset(abuf, 0x5A, 4096);
            OVERLAPPED ov;
            DWORD n = 0;

            /* Seed 4096 bytes with aligned write */
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = ev;
            CHECK(ResetEvent(ev));
            BOOL ok = WriteFile(hf, abuf, 4096, &n, &ov);
            CHECK(ok || GetLastError() == ERROR_IO_PENDING);
            CHECK(GetOverlappedResult(hf, &ov, &n, TRUE) && n == 4096);

            /* 4 misaligned cases with signaled event: event MUST remain signaled */
            struct { BOOL is_write; DWORD off; DWORD len; } cases[4] = {
                { FALSE, 0,   100 },
                { FALSE, 100, 512 },
                { TRUE,  0,   100 },
                { TRUE,  100, 512 },
            };
            for (int i = 0; i < 4; i++) {
                memset(&ov, 0, sizeof(ov));
                ov.Offset = cases[i].off;
                ov.Internal = 0x12345678u;
                ov.hEvent = ev;
                n = 77;
                CHECK(SetEvent(ev));
                SetLastError(0);
                ok = cases[i].is_write
                    ? WriteFile(hf, abuf, cases[i].len, &n, &ov)
                    : ReadFile(hf, abuf, cases[i].len, &n, &ov);
                CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER);
                CHECK(n == 0);
                CHECK((DWORD)ov.Internal == 0x103u);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0); /* OVL-12: event stays set */

                /* Also verify reset event stays reset */
                memset(&ov, 0, sizeof(ov));
                ov.Offset = cases[i].off;
                ov.hEvent = ev;
                CHECK(ResetEvent(ev));
                SetLastError(0);
                ok = cases[i].is_write
                    ? WriteFile(hf, abuf, cases[i].len, &n, &ov)
                    : ReadFile(hf, abuf, cases[i].len, &n, &ov);
                CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER);
                CHECK((DWORD)ov.Internal == 0x103u);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
            }

            /* Locked range WriteFile parity (Win11 sweep371:65): 0/33, Internal=0x103, event RESET */
            HANDLE hf2 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            CHECK(hf2 != INVALID_HANDLE_VALUE);
            if (hf2 != INVALID_HANDLE_VALUE) {
                CHECK(LockFile(hf, 0, 0, 512, 0));
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = ev;
                CHECK(SetEvent(ev));
                SetLastError(0);
                ok = WriteFile(hf2, abuf, 512, &n, &ov);
                CHECK(!ok && GetLastError() == ERROR_LOCK_VIOLATION);
                CHECK((DWORD)ov.Internal == 0x103u);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
                CHECK(UnlockFile(hf, 0, 0, 512, 0));
                CloseHandle(hf2);
            }
            VirtualFree(abuf, 0, MEM_RELEASE);
        }
        CloseHandle(hf);
    }

    CloseHandle(ev);
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---- 2. H18D-9: long (>1040 WCHAR) paths in GetVolumePathNameW & mount resolution ---- */
static void test_long_mount_paths(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tl = GetTempPathW(MAX_PATH, tmp);
    CHECK(tl > 0 && tl < MAX_PATH);

    static WCHAR dirs[36][2048];
    int depth = 0;
    WCHAR path[2048];
    swprintf(path, 2048, L"%sh18_lm_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(path, NULL));
    wcscpy(dirs[depth++], path);

    while (wcslen(path) < 1120 && depth < 32) {
        WCHAR seg[64];
        swprintf(seg, 64, L"\\d%02d_0123456789abcdef0123456789abcdef0123456789abcdef", depth);
        wcscat(path, seg);
        CHECK(CreateDirectoryW(path, NULL));
        wcscpy(dirs[depth++], path);
    }
    CHECK(wcslen(path) >= 1120);

    WCHAR mnt_dir[2048], mnt_slash[2048], sub_path[2048], nomnt_dir[2048], nomnt_slash[2048];
    swprintf(mnt_dir, 2048, L"%s\\mnt", path);
    CHECK(CreateDirectoryW(mnt_dir, NULL));
    wcscpy(dirs[depth++], mnt_dir);
    swprintf(mnt_slash, 2048, L"%s\\", mnt_dir);
    swprintf(sub_path, 2048, L"%s\\sub", mnt_dir);

    swprintf(nomnt_dir, 2048, L"%s\\plain", path);
    CHECK(CreateDirectoryW(nomnt_dir, NULL));
    wcscpy(dirs[depth++], nomnt_dir);
    swprintf(nomnt_slash, 2048, L"%s\\", nomnt_dir);

    WCHAR c_vol[64] = { 0 };
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", c_vol, 64));

    /* Non-mounted long dir: tt_resolve_mount_path must succeed so error is ERROR_NOT_A_REPARSE_POINT (4390),
     * not ERROR_PATH_NOT_FOUND (3) from MAX_PATH*4 truncation. */
    WCHAR got_vol[64] = { 0 };
    SetLastError(0);
    BOOL ok = GetVolumeNameForVolumeMountPointW(nomnt_slash, got_vol, 64);
    CHECK(!ok && GetLastError() == ERROR_NOT_A_REPARSE_POINT);

    /* Mount C: volume at the empty >1120-char directory */
    CHECK(SetVolumeMountPointW(mnt_slash, c_vol));

    /* GetVolumeNameForVolumeMountPointW on >1120-char mount point */
    got_vol[0] = 0;
    CHECK(GetVolumeNameForVolumeMountPointW(mnt_slash, got_vol, 64));
    CHECK(_wcsicmp(got_vol, c_vol) == 0);

    /* GetVolumePathNameW on child path under >1120-char mount point */
    WCHAR got_root[2048] = { 0 };
    CHECK(GetVolumePathNameW(sub_path, got_root, 2048));
    CHECK(_wcsicmp(got_root, mnt_slash) == 0);

    /* GetVolumeInformationW on >1120-char mount point */
    WCHAR vname[64] = { 0 }, fsname[64] = { 0 };
    DWORD serial = 0;
    CHECK(GetVolumeInformationW(mnt_slash, vname, 64, &serial, NULL, NULL, fsname, 64));

    CHECK(DeleteVolumeMountPointW(mnt_slash));
    for (int i = depth - 1; i >= 0; i--) RemoveDirectoryW(dirs[i]);
}

/* ---- 3. H18D-2: SRW_WBARRIER invariant & TryAcquireSRWLockShared with SRW_SWAIT ---- */
static volatile LONG w1_going, r2_going, r_done;
static SRWLOCK srw1 = SRWLOCK_INIT;

static BOOL wait_srw_bits(SRWLOCK *l, uintptr_t mask)
{
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 3000; Sleep(1)) {
        uintptr_t v = (uintptr_t)*(void *volatile *)&l->Ptr;
        if ((v & mask) == mask) { Sleep(5); return TRUE; }
    }
    return FALSE;
}

static DWORD WINAPI w1_excl_proc(void *arg)
{
    SRWLOCK *l = (SRWLOCK *)arg;
    InterlockedExchange(&w1_going, 1);
    AcquireSRWLockExclusive(l);
    ReleaseSRWLockExclusive(l);
    return 0;
}

static DWORD WINAPI r_shared_proc(void *arg)
{
    SRWLOCK *l = (SRWLOCK *)arg;
    InterlockedExchange(&r2_going, 1);
    AcquireSRWLockShared(l);
    InterlockedExchange(&r_done, 1);
    ReleaseSRWLockShared(l);
    return 0;
}

/* Two SRWLOCKs in the exact same stopped_writers_of() hash bucket ((a >> 3 ^ a >> 11) & 255):
 * base aligned to 4096 => base+0 and base+2056 (0x808) always hash to the identical bucket. */
static unsigned char srw_arena[4096] __attribute__((aligned(4096)));

static void test_srw_wbarrier_and_stopped_writer(void)
{
    /* 3a. SRW_WBARRIER invariant checks (Titania layout: SRW_SWAIT=2, SRW_WBARRIER=8, SRW_SHARED_ONE=0x10000) */
    SRWLOCK *srw_a = (SRWLOCK *)(srw_arena + 0);
    SRWLOCK *srw_b = (SRWLOCK *)(srw_arena + 2056);
    InitializeSRWLock(srw_a);
    InitializeSRWLock(srw_b);

    AcquireSRWLockShared(srw_a);
    if ((uintptr_t)srw_a->Ptr == 0x10000u) {
        /* Suspend a writer on srw_a (same stopped_writers bucket as srw_b) */
        w1_going = 0;
        HANDLE tw2 = CreateThread(NULL, 0, w1_excl_proc, srw_a, 0, NULL);
        CHECK(tw2 != NULL);
        while (!w1_going) Sleep(1);
        CHECK(wait_srw_bits(srw_a, 0x10u));
        CHECK(SuspendThread(tw2) != (DWORD)-1);

        /* (i) Active reader + spinning writer (SRW_WBARRIER) suspended; contending reader R2 enters:
         * R2 must NOT set SRW_SWAIT, and once the active reader releases, R2 must acquire & finish
         * (no deadlock!), leaving SRW_WBARRIER and SRW_SWAIT cleared. */
        srw_b->Ptr = (void *)(uintptr_t)(0x10000u | 0x8u);
        r2_going = 0; r_done = 0;
        HANDLE tr3 = CreateThread(NULL, 0, r_shared_proc, srw_b, 0, NULL);
        CHECK(tr3 != NULL);
        while (!r2_going) Sleep(1);
        Sleep(15); /* past the 400-iter spin */
        CHECK(((uintptr_t)srw_b->Ptr & 0x2u) == 0); /* SRW_SWAIT must NOT be set */
        ReleaseSRWLockShared(srw_b);
        DWORD wres = WaitForSingleObject(tr3, 2000);
        CHECK(wres == WAIT_OBJECT_0 && r_done == 1);
        CHECK(((uintptr_t)srw_b->Ptr & (0x2u | 0x8u)) == 0);
        if (wres != WAIT_OBJECT_0) TerminateThread(tr3, 1);
        CloseHandle(tr3);

        /* (ii) Orphaned SRW_WBARRIER after active reader released while spinning writer is stopped:
         * TryAcquireSRWLockShared must succeed and clear SRW_WBARRIER. */
        srw_b->Ptr = (void *)(uintptr_t)0x8u;
        BOOLEAN got_b = TryAcquireSRWLockShared(srw_b);
        CHECK(got_b != 0);
        if (got_b) {
            CHECK(((uintptr_t)srw_b->Ptr & 0x8u) == 0);
            ReleaseSRWLockShared(srw_b);
        }

        /* Resume tw2 so stopped_writers_of(srw_b) returns to 0 */
        CHECK(ResumeThread(tw2) != (DWORD)-1);
        ReleaseSRWLockShared(srw_a);
        CHECK(WaitForSingleObject(tw2, 5000) == WAIT_OBJECT_0);
        CloseHandle(tw2);

        /* (iii) Preempted (not stopped) spinning writer holding SRW_WBARRIER:
         * AcquireSRWLockShared must NEVER set SRW_SWAIT while SRW_EXCL==0 && SRW_WWAIT==0,
         * and must wake promptly once SRW_WBARRIER clears (never permanently stuck). */
        srw_b->Ptr = (void *)(uintptr_t)(0x10000u | 0x8u);
        r2_going = 0; r_done = 0;
        HANDLE tr4 = CreateThread(NULL, 0, r_shared_proc, srw_b, 0, NULL);
        CHECK(tr4 != NULL);
        while (!r2_going) Sleep(1);
        Sleep(15); /* past the 400-iter spin into yield */
        uintptr_t cur = (uintptr_t)srw_b->Ptr;
        CHECK((cur & 0x2u) == 0); /* SRW_SWAIT invariant MUST hold */
        /* Clear SRW_WBARRIER and release active reader: tr4 must acquire & finish (not hang!) */
        InterlockedAnd((volatile LONG *)&srw_b->Ptr, ~(LONG)0x8u);
        ReleaseSRWLockShared(srw_b);
        DWORD wres4 = WaitForSingleObject(tr4, 2000);
        CHECK(wres4 == WAIT_OBJECT_0 && r_done == 1);
        if (wres4 != WAIT_OBJECT_0) TerminateThread(tr4, 1);
        CloseHandle(tr4);
    } else {
        ReleaseSRWLockShared(srw_a);
    }

    /* 3b. Win11 sweep338:12 parity: with queued writer + waiting reader behind it, after release
     * TryAcquireSRWLockShared still returns FALSE (no regression of test_wake_order_1440 locks). */
    AcquireSRWLockShared(&srw1);
    w1_going = 0; r2_going = 0; r_done = 0;
    HANDLE tw = CreateThread(NULL, 0, w1_excl_proc, &srw1, 0, NULL);
    CHECK(tw != NULL);
    while (!w1_going) Sleep(1);
    CHECK(wait_srw_bits(&srw1, 0x10u));
    HANDLE tr = CreateThread(NULL, 0, r_shared_proc, &srw1, 0, NULL);
    CHECK(tr != NULL);
    while (!r2_going) Sleep(1);
    CHECK(wait_srw_bits(&srw1, 0x12u));
    CHECK(SuspendThread(tw) != (DWORD)-1);
    ReleaseSRWLockShared(&srw1);
    CHECK(TryAcquireSRWLockShared(&srw1) == 0);
    CHECK(ResumeThread(tw) != (DWORD)-1);
    CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(tr, 5000) == WAIT_OBJECT_0);
    CHECK(r_done == 1);
    CloseHandle(tw);
    CloseHandle(tr);
}

int main(void)
{
    test_overlapped_file_events();
    test_long_mount_paths();
    test_srw_wbarrier_and_stopped_writer();
    if (fails) {
        printf("TEST_H18_FILESYNC_1440 FAILED (%ld)\n", (long)fails);
        return 1;
    }
    printf("TEST_H18_FILESYNC_1440 OK\n");
    return 0;
}
