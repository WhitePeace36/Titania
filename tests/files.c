#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

/* byte-range locks, attributes, file times: at least one successful and one failing case each */
static int rfails;
#define RCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); rfails++; } } while (0)
static int test_locks_attrs_times(void)
{
    HANDLE a = CreateFileA("locktest.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE b = CreateFileA("locktest.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    OVERLAPPED o = { 0 };
    /* LockFile / UnlockFile */
    SetLastError(0);
    RCHECK(!LockFile((HANDLE)(ULONG_PTR)0xdead0, 0, 0, 10, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    RCHECK(LockFile(a, 0, 0, 100, 0));
    SetLastError(0);
    RCHECK(!LockFile(b, 50, 0, 10, 0) && GetLastError() == ERROR_LOCK_VIOLATION);        /* another handle */
    SetLastError(0);
    RCHECK(!LockFile(a, 99, 0, 2, 0) && GetLastError() == ERROR_LOCK_VIOLATION);         /* overlapping, same handle */
    RCHECK(LockFile(b, 100, 0, 10, 0));                                                   /* adjacent */
    RCHECK(LockFile(a, 0, 0, 0, 0));                                                      /* zero length: allowed */
    SetLastError(0);
    RCHECK(!UnlockFile(a, 0, 0, 50, 0) && GetLastError() == ERROR_NOT_LOCKED);            /* not the locked range */
    RCHECK(UnlockFile(a, 0, 0, 100, 0));
    RCHECK(LockFile(b, 50, 0, 10, 0));                                                    /* free now */
    RCHECK(UnlockFile(b, 50, 0, 10, 0) && UnlockFile(b, 100, 0, 10, 0));
    /* LockFileEx: shared locks coexist, exclusive conflicts */
    SetLastError(0);
    RCHECK(!LockFileEx(a, 0, 0, 10, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    o.Offset = 1000;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));
    RCHECK(LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));                       /* shared + shared */
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(a, 0, 10, 0, &o) && UnlockFileEx(b, 0, 10, 0, &o));
    RCHECK(LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &o));
    SetLastError(0);
    RCHECK(!UnlockFileEx(b, 0, 6, 0, &o) && GetLastError() == ERROR_NOT_LOCKED);
    RCHECK(UnlockFileEx(b, 0, 5, 0, &o));
    /* SetFileTime */
    FILETIME w = { 0x12345000, 0x01d00000 }, got, zero = { 0, 0 };
    SetLastError(0);
    RCHECK(!SetFileTime((HANDLE)(ULONG_PTR)0xdead0, NULL, NULL, &w) && GetLastError() == ERROR_INVALID_HANDLE);
    RCHECK(SetFileTime(a, NULL, NULL, &w) && GetFileTime(a, NULL, NULL, &got) && got.dwHighDateTime == w.dwHighDateTime && got.dwLowDateTime == w.dwLowDateTime);
    RCHECK(SetFileTime(a, NULL, NULL, &zero) && GetFileTime(a, NULL, NULL, &got) && got.dwLowDateTime == w.dwLowDateTime);   /* 0: unchanged */
    CloseHandle(a); CloseHandle(b);
    /* SetFileAttributes */
    SetLastError(0);
    RCHECK(!SetFileAttributesA("no_such_file.bin", FILE_ATTRIBUTE_HIDDEN) && GetLastError() == ERROR_FILE_NOT_FOUND);
    RCHECK(SetFileAttributesA("locktest.bin", FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY));
    DWORD at = GetFileAttributesA("locktest.bin");
    RCHECK(at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_READONLY) && (at & FILE_ATTRIBUTE_HIDDEN) && (at & FILE_ATTRIBUTE_SYSTEM) && !(at & FILE_ATTRIBUTE_ARCHIVE));
    WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA("locktest.bin", &fd);
    RCHECK(fh != INVALID_HANDLE_VALUE && (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN));    /* the same attributes when listing */
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    SetLastError(0);
    RCHECK(CreateFileA("locktest.bin", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);   /* read-only for real */
    RCHECK(SetFileAttributesA("locktest.bin", FILE_ATTRIBUTE_NORMAL) && GetFileAttributesA("locktest.bin") == FILE_ATTRIBUTE_NORMAL);
    RCHECK(DeleteFileA("locktest.bin"));
    /* MoveFileEx with no new name deletes; a missing file fails with ERROR_FILE_NOT_FOUND (bug: the
     * error was not set) */
    HANDLE mf = CreateFileA("mvdel.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(mf);
    RCHECK(MoveFileExA("mvdel.bin", NULL, 0) && GetFileAttributesA("mvdel.bin") == INVALID_FILE_ATTRIBUTES);
    SetLastError(0);
    RCHECK(!MoveFileExA("mvdel.bin", NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    return rfails;
}
/* ReadFile/WriteFile with an OVERLAPPED on a handle opened without FILE_FLAG_OVERLAPPED transfer at
 * the OVERLAPPED's offset and leave the file pointer after the transfer (bug: pread/pwrite left it
 * where it was, so a following plain ReadFile/WriteFile used the old position) */
static int test_sync_handle_overlapped_offset(void)
{
    HANDLE h = CreateFileA("ovpos.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE);
    DWORD n = 0; char b[16] = { 0 };
    RCHECK(WriteFile(h, "0123456789", 10, &n, NULL) && n == 10);
    OVERLAPPED o = { 0 };
    o.Offset = 2;
    RCHECK(WriteFile(h, "ab", 2, &n, &o) && n == 2);
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);              /* after the positioned write */
    RCHECK(WriteFile(h, "c", 1, &n, NULL) && n == 1);                     /* lands at 4 */
    o.Offset = 1;
    RCHECK(ReadFile(h, b, 3, &n, &o) && n == 3 && !memcmp(b, "1ab", 3));
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);              /* after the positioned read */
    RCHECK(ReadFile(h, b, 3, &n, NULL) && n == 3 && !memcmp(b, "c56", 3));
    /* failing case: past the end the read fails with ERROR_HANDLE_EOF */
    o.Offset = 50;
    SetLastError(0);
    RCHECK(!ReadFile(h, b, 3, &n, &o) && GetLastError() == ERROR_HANDLE_EOF && n == 0);
    CloseHandle(h);
    DeleteFileA("ovpos.bin");
    return rfails;
}
/* SetFilePointer(Ex): a position before the start fails with ERROR_NEGATIVE_SEEK and an unknown
 * move method with ERROR_INVALID_PARAMETER (bug: ERROR_INVALID_PARAMETER from lseek's EINVAL, and
 * an unknown method moved from the end) */
static int test_set_file_pointer_errors(void)
{
    HANDLE h = CreateFileA("seekerr.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n; LARGE_INTEGER d, np;
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "0123456789", 10, &n, NULL));
    d.QuadPart = 4; np.QuadPart = 0;
    RCHECK(SetFilePointerEx(h, d, &np, FILE_BEGIN) && np.QuadPart == 4);
    SetLastError(0);
    RCHECK(SetFilePointer(h, -1, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK);
    d.QuadPart = -5;
    SetLastError(0);
    RCHECK(!SetFilePointerEx(h, d, &np, FILE_CURRENT) && GetLastError() == ERROR_NEGATIVE_SEEK);
    d.QuadPart = 0;
    SetLastError(0);
    RCHECK(!SetFilePointerEx(h, d, &np, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);   /* the failures left it alone */
    CloseHandle(h);
    DeleteFileA("seekerr.bin");
    return rfails;
}
/* ---- share modes and delete semantics (src/share.cpp) ---- */
static int sfails;
#define SCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); sfails++; } } while (0)
static BOOL exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static BOOL gone(const char *p) { return GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND; }
/* LockFile/UnlockFile(Ex) edge cases: zero-length locks, a range ending at 2^64, shared locks over the
 * handle's own exclusive ones, waiting, close and DuplicateHandle */
static HANDLE lk_wait_h; static volatile LONG lk_wait_done; static BOOL lk_wait_ok;
static DWORD WINAPI lk_waiter(void *p)
{
    OVERLAPPED o = { 0 }; (void)p;
    o.Offset = 700;
    lk_wait_ok = LockFileEx(lk_wait_h, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &o);   /* waits */
    InterlockedExchange(&lk_wait_done, 1);
    return 0;
}
static int test_lock_ranges(void)
{
    int before = rfails;
    HANDLE a = CreateFileA("lockrange.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE b = CreateFileA("lockrange.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    OVERLAPPED o = { 0 };
    /* zero-length unlock without a lock (bug: succeeded) */
    SetLastError(0);
    RCHECK(!UnlockFile(a, 0, 0, 0, 0) && GetLastError() == ERROR_NOT_LOCKED);
    RCHECK(LockFile(a, 0, 0, 0, 0) && UnlockFile(a, 0, 0, 0, 0));
    SetLastError(0);
    RCHECK(!UnlockFile(a, 0, 0, 0, 0) && GetLastError() == ERROR_NOT_LOCKED);              /* only once */
    /* a zero-length lock at 100 conflicts with ranges strictly around it (bug: conflicted with nothing) */
    RCHECK(LockFile(a, 100, 0, 0, 0));
    SetLastError(0);
    RCHECK(!LockFile(a, 98, 0, 4, 0) && GetLastError() == ERROR_LOCK_VIOLATION);           /* same handle */
    SetLastError(0);
    RCHECK(!LockFile(b, 98, 0, 4, 0) && GetLastError() == ERROR_LOCK_VIOLATION);           /* another handle */
    SetLastError(0);
    RCHECK(!LockFile(b, 99, 0, 2, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    o.Offset = 98;
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 4, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);   /* shared vs exclusive */
    RCHECK(LockFile(b, 100, 0, 10, 0));                                                     /* starts at it */
    RCHECK(LockFile(b, 90, 0, 10, 0));                                                      /* ends at it */
    RCHECK(LockFile(b, 100, 0, 0, 0));                                                      /* zero-length beside zero-length */
    RCHECK(LockFile(a, 100, 0, 0, 0));                                                      /* twice on one handle */
    SetLastError(0);
    RCHECK(!UnlockFile(a, 101, 0, 0, 0) && GetLastError() == ERROR_NOT_LOCKED);            /* another offset */
    RCHECK(UnlockFile(a, 100, 0, 0, 0) && UnlockFile(a, 100, 0, 0, 0));
    SetLastError(0);
    RCHECK(!UnlockFile(a, 100, 0, 0, 0) && GetLastError() == ERROR_NOT_LOCKED);            /* b's is not a's */
    RCHECK(UnlockFile(b, 100, 0, 0, 0) && UnlockFile(b, 100, 0, 10, 0) && UnlockFile(b, 90, 0, 10, 0));
    RCHECK(LockFile(b, 98, 0, 4, 0) && UnlockFile(b, 98, 0, 4, 0));                        /* free again */
    /* a zero-length lock inside another handle's range */
    RCHECK(LockFile(a, 0, 0, 100, 0));
    SetLastError(0);
    RCHECK(!LockFile(b, 50, 0, 0, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(LockFile(b, 0, 0, 0, 0) && LockFile(b, 100, 0, 0, 0));                           /* at its edges */
    RCHECK(UnlockFile(b, 0, 0, 0, 0) && UnlockFile(b, 100, 0, 0, 0) && UnlockFile(a, 0, 0, 100, 0));
    o.Offset = 0;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o));                        /* shared range */
    o.Offset = 50;
    RCHECK(LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &o));                          /* shared zero-length in it */
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(b, 0, 0, 0, &o));
    o.Offset = 0;
    RCHECK(UnlockFileEx(a, 0, 100, 0, &o));
    /* a range ending exactly at 2^64 (bug: ERROR_INVALID_PARAMETER); one beyond wraps */
    RCHECK(LockFile(a, ~0u, ~0u, 1, 0));
    SetLastError(0);
    RCHECK(!LockFile(b, ~0u, ~0u, 1, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFile(a, ~0u, ~0u, 1, 0));
    RCHECK(LockFile(a, 0, 0x10000000, 0, 0xf0000000));
    SetLastError(0);
    RCHECK(!LockFile(b, 0, 0x20000000, 20, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFile(a, 0, 0x10000000, 0, 0xf0000000));
    SetLastError(0);
    RCHECK(!LockFile(a, 0, 0x10000000, 1, 0xf0000000) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    RCHECK(!LockFile(a, ~0u, ~0u, 2, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    RCHECK(LockFile(a, 0, 0, ~0u, ~0u) && UnlockFile(a, 0, 0, ~0u, ~0u));                   /* the whole space but the last byte */
    /* a handle may stack a shared lock on its own exclusive one (bug: ERROR_LOCK_VIOLATION); the
     * exclusive one is unlocked first */
    o.Offset = 300;
    RCHECK(LockFileEx(a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o));
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o));
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);   /* still exclusive */
    SetLastError(0);
    RCHECK(!LockFileEx(a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(a, 0, 100, 0, &o));
    RCHECK(LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &o));                        /* shared left: shared joins */
    RCHECK(UnlockFileEx(b, 0, 100, 0, &o) && UnlockFileEx(a, 0, 100, 0, &o));
    SetLastError(0);
    RCHECK(!UnlockFileEx(a, 0, 100, 0, &o) && GetLastError() == ERROR_NOT_LOCKED);
    /* LockFileEx without FAIL_IMMEDIATELY waits for another handle of the process to unlock */
    RCHECK(LockFile(a, 700, 0, 10, 0));
    lk_wait_h = b; lk_wait_done = 0; lk_wait_ok = FALSE;
    HANDLE th = CreateThread(NULL, 0, lk_waiter, NULL, 0, NULL);
    Sleep(150);
    RCHECK(!lk_wait_done);
    RCHECK(UnlockFile(a, 700, 0, 10, 0));
    RCHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && lk_wait_ok);
    CloseHandle(th);
    SetLastError(0);
    RCHECK(!LockFile(a, 700, 0, 10, 0) && GetLastError() == ERROR_LOCK_VIOLATION);         /* the waiter holds it now */
    RCHECK(UnlockFile(b, 700, 0, 10, 0));
    /* closing a handle releases its zero-length locks too */
    HANDLE c = CreateFileA("lockrange.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(c != INVALID_HANDLE_VALUE && LockFile(c, 500, 0, 0, 0) && LockFile(c, 600, 0, 10, 0));   /* exclusive on a read-only handle */
    SetLastError(0);
    RCHECK(!LockFile(b, 490, 0, 20, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    CloseHandle(c);
    RCHECK(LockFile(b, 490, 0, 20, 0) && LockFile(b, 600, 0, 10, 0));
    RCHECK(UnlockFile(b, 490, 0, 20, 0) && UnlockFile(b, 600, 0, 10, 0));
    /* a duplicated handle is the same file object: it owns the same locks */
    HANDLE d;
    RCHECK(DuplicateHandle(GetCurrentProcess(), a, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
    RCHECK(LockFile(a, 800, 0, 0, 0) && UnlockFile(d, 800, 0, 0, 0));
    CloseHandle(d);
    /* LockFileEx that must wait on an overlapped handle pends and completes through the OVERLAPPED
     * (bug: blocked the caller) */
    HANDLE ovh = CreateFileA("lockrange.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    OVERLAPPED po = { 0 }; DWORD pn = 0xdeadbeef;
    po.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    po.Offset = 900;
    RCHECK(LockFile(a, 900, 0, 10, 0));
    SetLastError(0xdeadbeef);
    RCHECK(!LockFileEx(ovh, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &po) && GetLastError() == ERROR_IO_PENDING);
    RCHECK(po.Internal == 0x103 && WaitForSingleObject(po.hEvent, 100) == WAIT_TIMEOUT);
    RCHECK(UnlockFile(a, 900, 0, 10, 0));
    RCHECK(WaitForSingleObject(po.hEvent, 3000) == WAIT_OBJECT_0 && GetOverlappedResult(ovh, &po, &pn, FALSE) && pn == 0);
    SetLastError(0);
    RCHECK(!LockFile(b, 900, 0, 10, 0) && GetLastError() == ERROR_LOCK_VIOLATION);           /* granted to ovh */
    RCHECK(UnlockFile(ovh, 900, 0, 10, 0));
    /* CancelIoEx ends the wait: ERROR_OPERATION_ABORTED, nothing locked */
    RCHECK(LockFile(a, 900, 0, 10, 0));
    RCHECK(!LockFileEx(ovh, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &po) && GetLastError() == ERROR_IO_PENDING);
    RCHECK(CancelIoEx(ovh, &po));
    SetLastError(0xdeadbeef);
    RCHECK(!GetOverlappedResult(ovh, &po, &pn, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    RCHECK(UnlockFile(a, 900, 0, 10, 0));
    SetLastError(0);
    RCHECK(!UnlockFile(ovh, 900, 0, 10, 0) && GetLastError() == ERROR_NOT_LOCKED);
    /* a completion port gets a packet for a lock granted at once and for one granted later */
    HANDLE port = CreateIoCompletionPort(ovh, NULL, 55, 0);
    DWORD qn; ULONG_PTR key; OVERLAPPED *qo;
    RCHECK(port && LockFileEx(ovh, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &po));
    RCHECK(GetQueuedCompletionStatus(port, &qn, &key, &qo, 1000) && key == 55 && qo == &po);
    RCHECK(UnlockFile(ovh, 900, 0, 10, 0) && LockFile(a, 900, 0, 10, 0));
    RCHECK(!LockFileEx(ovh, 0, 0, 10, 0, &po) && GetLastError() == ERROR_IO_PENDING);
    RCHECK(!GetQueuedCompletionStatus(port, &qn, &key, &qo, 100) && GetLastError() == WAIT_TIMEOUT);
    RCHECK(UnlockFile(a, 900, 0, 10, 0));
    RCHECK(GetQueuedCompletionStatus(port, &qn, &key, &qo, 3000) && key == 55 && qo == &po);
    RCHECK(UnlockFile(ovh, 900, 0, 10, 0));
    /* closing the handle ends a waiting lock with STATUS_CANCELLED */
    RCHECK(LockFile(a, 900, 0, 10, 0));
    ResetEvent(po.hEvent);
    RCHECK(!LockFileEx(ovh, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &po) && GetLastError() == ERROR_IO_PENDING);
    CloseHandle(ovh);
    RCHECK(WaitForSingleObject(po.hEvent, 3000) == WAIT_OBJECT_0 && po.Internal == 0xC0000120);
    RCHECK(GetQueuedCompletionStatus(port, &qn, &key, &qo, 3000) == FALSE && qo == &po && GetLastError() == ERROR_OPERATION_ABORTED);
    RCHECK(UnlockFile(a, 900, 0, 10, 0));
    CloseHandle(port); CloseHandle(po.hEvent);
    /* invalid handles */
    SetLastError(0);
    RCHECK(!UnlockFile((HANDLE)(ULONG_PTR)0xdead0, 0, 0, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    RCHECK(!LockFile((HANDLE)(ULONG_PTR)0xdead0, 0, 0, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(a); CloseHandle(b);
    DeleteFileA("lockrange.bin");
    return rfails != before;
}
static DWORD run_child(const char *args);
/* locks against another process (bug: a GENERIC_READ handle's exclusive lock was a shared one there, a range
 * reaching past 2^63 stopped at 2^63 - 1, a shared lock stacked on the handle's exclusive one downgraded it) */
static int test_lock_cross_process(void)
{
    int before = rfails;
    char full[MAX_PATH], args[MAX_PATH + 96];
    HANDLE w = CreateFileA("xlock.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    GetFullPathNameA("xlock.bin", MAX_PATH, full, NULL);
    HANDLE r = CreateFileA("xlock.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(w != INVALID_HANDLE_VALUE && r != INVALID_HANDLE_VALUE);
#define TRY(excl, off, len) (snprintf(args, sizeof args, "lock-try \"%s\" %d 0x%llx 0x%llx", full, excl, (unsigned long long)(off), (unsigned long long)(len)), run_child(args))
    RCHECK(TRY(1, 100, 10) == 0);                                          /* nothing held */
    RCHECK(LockFile(r, 100, 0, 10, 0));                                    /* exclusive on a read-only handle */
    RCHECK(TRY(0, 105, 1) == ERROR_LOCK_VIOLATION);
    RCHECK(TRY(1, 105, 1) == ERROR_LOCK_VIOLATION);
    RCHECK(TRY(1, 110, 5) == 0);                                           /* beside it */
    RCHECK(UnlockFile(r, 100, 0, 10, 0) && TRY(1, 105, 1) == 0);           /* released */
    OVERLAPPED o = { 0 };
    o.Offset = 200;
    RCHECK(LockFileEx(w, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));          /* shared */
    RCHECK(TRY(0, 200, 10) == 0 && TRY(1, 205, 1) == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(w, 0, 10, 0, &o));
    o.Offset = 300;
    RCHECK(LockFileEx(w, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));
    RCHECK(LockFileEx(w, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));          /* shared on top of its own exclusive */
    RCHECK(TRY(0, 300, 10) == ERROR_LOCK_VIOLATION);                       /* still exclusive */
    RCHECK(UnlockFileEx(w, 0, 10, 0, &o));                                 /* the exclusive one goes first */
    RCHECK(TRY(0, 300, 10) == 0 && TRY(1, 300, 10) == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(w, 0, 10, 0, &o) && TRY(1, 300, 10) == 0);
    /* a range reaching past 2^63 holds to the end */
    RCHECK(LockFile(w, 0xFFFFFFFE, 0x7FFFFFFF, 4, 0));
    RCHECK(TRY(1, 0x7FFFFFFFFFFFFFFFull, 1) == ERROR_LOCK_VIOLATION);
    RCHECK(TRY(0, 0x7FFFFFFFFFFFFFF0ull, 4) == 0);
    RCHECK(UnlockFile(w, 0xFFFFFFFE, 0x7FFFFFFF, 4, 0) && TRY(1, 0x7FFFFFFFFFFFFFFFull, 1) == 0);
    /* closing one handle releases its locks, not another handle's on an overlapping kernel range */
    o.Offset = 400;
    RCHECK(LockFileEx(r, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));          /* shared */
    o.Offset = 405;
    RCHECK(LockFileEx(w, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));          /* shared, overlapping r's */
    RCHECK(TRY(1, 402, 1) == ERROR_LOCK_VIOLATION);
    CloseHandle(r);
    RCHECK(TRY(1, 400, 5) == 0 && TRY(1, 407, 1) == ERROR_LOCK_VIOLATION && TRY(0, 407, 1) == 0);
    CloseHandle(w);
    RCHECK(TRY(1, 400, 20) == 0);
#undef TRY
    DeleteFileA("xlock.bin");
    return rfails != before;
}
static void make_file(const char *p) { HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, "data", 4, &w, NULL); CloseHandle(h); }
static BOOL delete_pending(HANDLE h) { FILE_STANDARD_INFO si; return GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.DeletePending; }
/* Windows' rule (IoCheckShareAccess), as Wine's kernel32 tests state it */
static DWORD map_access(DWORD a)
{
    if (a & GENERIC_READ) a |= FILE_GENERIC_READ;
    if (a & GENERIC_WRITE) a |= FILE_GENERIC_WRITE;
    if (a & GENERIC_EXECUTE) a |= FILE_GENERIC_EXECUTE;
    return a & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE | DELETE);
}
static BOOL share_ok(DWORD a1, DWORD s1, DWORD a2, DWORD s2)
{
    a1 = map_access(a1); a2 = map_access(a2);
    if (!a1) s1 = 7;
    if (!a2) s2 = 7;
    if ((a1 & (FILE_READ_DATA | FILE_EXECUTE)) && !(s2 & FILE_SHARE_READ)) return FALSE;
    if ((a1 & (FILE_WRITE_DATA | FILE_APPEND_DATA)) && !(s2 & FILE_SHARE_WRITE)) return FALSE;
    if ((a1 & DELETE) && !(s2 & FILE_SHARE_DELETE)) return FALSE;
    if ((a2 & (FILE_READ_DATA | FILE_EXECUTE)) && !(s1 & FILE_SHARE_READ)) return FALSE;
    if ((a2 & (FILE_WRITE_DATA | FILE_APPEND_DATA)) && !(s1 & FILE_SHARE_WRITE)) return FALSE;
    if ((a2 & DELETE) && !(s1 & FILE_SHARE_DELETE)) return FALSE;
    return TRUE;
}
/* CreateFile share modes: every pair of opens of one file (bug: share modes were ignored, any open
 * succeeded) */
static void test_share_matrix(void)
{
    static const DWORD acc[] = { 0, GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, DELETE, GENERIC_READ | DELETE,
                                 FILE_READ_ATTRIBUTES, FILE_EXECUTE, FILE_APPEND_DATA, GENERIC_EXECUTE, FILE_WRITE_ATTRIBUTES };
    int bad = 0;
    make_file("share.bin");
    for (int a1 = 0; a1 < (int)(sizeof acc / sizeof *acc); a1++)
        for (DWORD s1 = 0; s1 < 8; s1++) {
            HANDLE h = CreateFileA("share.bin", acc[a1], s1, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) { printf("first open %lx/%lu failed %lu\n", acc[a1], s1, GetLastError()); bad++; continue; }
            for (int a2 = 0; a2 < (int)(sizeof acc / sizeof *acc); a2++)
                for (DWORD s2 = 0; s2 < 8; s2++) {
                    SetLastError(0xdeadbeef);
                    HANDLE h2 = CreateFileA("share.bin", acc[a2], s2, NULL, OPEN_EXISTING, 0, NULL);
                    DWORD e = GetLastError();
                    BOOL want = share_ok(acc[a1], s1, acc[a2], s2);
                    if (want != (h2 != INVALID_HANDLE_VALUE) || (!want && e != ERROR_SHARING_VIOLATION) || (want && e != 0)) {
                        if (bad++ < 8) printf("share %lx/%lu then %lx/%lu: %s (err %lu)\n", acc[a1], s1, acc[a2], s2, h2 != INVALID_HANDLE_VALUE ? "opened" : "failed", e);
                    }
                    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
                }
            CloseHandle(h);
        }
    SCHECK(bad == 0);
    /* CREATE_ALWAYS on a file another handle denies writing to fails and leaves the file as it is */
    HANDLE h = CreateFileA("share.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    SCHECK(CreateFileA("share.bin", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    LARGE_INTEGER sz = { 0 };
    SCHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 4);
    /* duplicates are the same open: they add no share conflict */
    HANDLE d;
    SCHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CloseHandle(h);
    SetLastError(0);
    SCHECK(CreateFileA("share.bin", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(d);
    h = CreateFileA("share.bin", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);   /* the last close released it */
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    DeleteFileA("share.bin");
}

/* another process: "files.exe share-open <path> <access> <share>" exits with 0 or the error;
 * "files.exe share-hold <path> <event>" opens with share 0, signals and waits to be killed */
static int share_child(int argc, char **argv)
{
    if (!strcmp(argv[1], "share-open") && argc >= 5) {
        HANDLE h = CreateFileA(argv[2], strtoul(argv[3], NULL, 0), strtoul(argv[4], NULL, 0), NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return (int)GetLastError();
        CloseHandle(h);
        return 0;
    }
    if (!strcmp(argv[1], "share-delete") && argc >= 3) return DeleteFileA(argv[2]) ? 0 : (int)GetLastError();
    if (!strcmp(argv[1], "share-sleep")) { Sleep(60000); return 0; }
    if (!strcmp(argv[1], "lock-try") && argc >= 6) {   /* lock-try <path> <excl> <offset> <len>: 0 or the error */
        HANDLE h = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return 1000 + (int)GetLastError();
        ULONGLONG off = _strtoui64(argv[4], NULL, 0), len = _strtoui64(argv[5], NULL, 0);
        OVERLAPPED o = { 0 }; o.Offset = (DWORD)off; o.OffsetHigh = (DWORD)(off >> 32);
        BOOL ok = LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY | (atoi(argv[3]) ? LOCKFILE_EXCLUSIVE_LOCK : 0), 0, (DWORD)len, (DWORD)(len >> 32), &o);
        DWORD e = ok ? 0 : GetLastError();
        if (ok && !UnlockFileEx(h, 0, (DWORD)len, (DWORD)(len >> 32), &o)) e = 2000 + GetLastError();
        CloseHandle(h);
        return (int)e;
    }
    if (!strcmp(argv[1], "share-hold") && argc >= 4) {
        HANDLE h = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        if (h == INVALID_HANDLE_VALUE || !ev) return 1;
        SetEvent(ev);
        Sleep(60000);
        return 0;
    }
    return 99;
}
static DWORD run_child(const char *args)
{
    char self[MAX_PATH], cmd[2 * MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFF;
    WaitForSingleObject(pi.hProcess, 20000);
    DWORD code = 0xFFFFFFFE; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
/* share modes hold across processes, and a process that dies releases its opens (bug: other
 * processes were not checked at all) */
static void test_share_cross_process(void)
{
    char full[MAX_PATH], args[MAX_PATH + 64];
    make_file("xshare.bin");
    GetFullPathNameA("xshare.bin", MAX_PATH, full, NULL);
    HANDLE h = CreateFileA("xshare.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 7", full, (unsigned long)GENERIC_WRITE);
    SCHECK(run_child(args) == ERROR_SHARING_VIOLATION);                        /* we deny writing */
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 1", full, (unsigned long)GENERIC_READ);
    SCHECK(run_child(args) == 0);                                              /* read sharing read */
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 0", full, (unsigned long)GENERIC_READ);
    SCHECK(run_child(args) == ERROR_SHARING_VIOLATION);                        /* it would deny our read */
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 0", full, (unsigned long)FILE_READ_ATTRIBUTES);
    SCHECK(run_child(args) == 0);                                              /* no data access: never checked */
    snprintf(args, sizeof args, "share-delete \"%s\"", full);
    SCHECK(run_child(args) == ERROR_SHARING_VIOLATION && exists("xshare.bin")); /* we do not share delete */
    CloseHandle(h);
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 0", full, (unsigned long)(GENERIC_READ | GENERIC_WRITE));
    SCHECK(run_child(args) == 0);                                              /* closed: nothing left */
    /* the other process holds the file with share 0 and is killed: its open goes with it */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "titania_share_hold");
    char self[MAX_PATH], cmd[2 * MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" share-hold \"%s\" titania_share_hold", self, full);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    SCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    SCHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    SetLastError(0);
    SCHECK(CreateFileA("xshare.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    SetLastError(0);
    SCHECK(!DeleteFileA("xshare.bin") && GetLastError() == ERROR_SHARING_VIOLATION);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(ev);
    h = CreateFileA("xshare.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    /* an inherited handle keeps the share state in the child after the parent closed its copy */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    h = CreateFileA("xshare.bin", GENERIC_READ, 0, &sa, OPEN_EXISTING, 0, NULL);
    snprintf(cmd, sizeof cmd, "\"%s\" share-sleep", self);
    SCHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(h);
    Sleep(200);
    SetLastError(0);
    SCHECK(CreateFileA("xshare.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    SCHECK(DeleteFileA("xshare.bin"));
}

/* DeleteFile/RemoveDirectory: an open without FILE_SHARE_DELETE blocks them; with it the name goes at
 * once (POSIX semantics, Windows 10 1809+) while the handle keeps working (bug: deleted regardless) */
static void test_delete_open_file(void)
{
    make_file("del1.bin");
    HANDLE h = CreateFileA("del1.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    SCHECK(!DeleteFileA("del1.bin") && GetLastError() == ERROR_SHARING_VIOLATION && exists("del1.bin"));
    SetLastError(0);
    SCHECK(!MoveFileA("del1.bin", "del1b.bin") && GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(h);
    h = CreateFileA("del1.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(!delete_pending(h));
    SCHECK(DeleteFileA("del1.bin"));
    SCHECK(gone("del1.bin"));
    SCHECK(delete_pending(h));
    char b[8] = { 0 }; DWORD n;
    SCHECK(ReadFile(h, b, 4, &n, NULL) && n == 4 && !memcmp(b, "data", 4));
    HANDLE h2 = CreateFileA("del1.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);   /* the name is free again */
    SCHECK(h2 != INVALID_HANDLE_VALUE);
    CloseHandle(h2); CloseHandle(h);
    SCHECK(DeleteFileA("del1.bin"));
    SetLastError(0);
    SCHECK(!DeleteFileA("del1.bin") && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* directories */
    SCHECK(CreateDirectoryA("deldir", NULL));
    h = CreateFileA("deldir", DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    SetLastError(0);
    SCHECK(!RemoveDirectoryA("deldir") && GetLastError() == ERROR_SHARING_VIOLATION && exists("deldir"));
    CloseHandle(h);
    h = CreateFileA("deldir", DELETE, FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SCHECK(RemoveDirectoryA("deldir") && gone("deldir"));
    CloseHandle(h);
    SetLastError(0);
    SCHECK(!DeleteFileA(".") && GetLastError() == ERROR_ACCESS_DENIED);   /* a directory */
    make_file("notadir.bin");
    SetLastError(0);
    SCHECK(!RemoveDirectoryA("notadir.bin") && GetLastError() == ERROR_DIRECTORY);
    DeleteFileA("notadir.bin");
}

/* FILE_FLAG_DELETE_ON_CLOSE: the file goes when the last handle closes, not with the flagged one
 * (bug: the flagged handle's close deleted it under the other handles); after that close the file is
 * delete-pending and cannot be opened */
static void test_delete_on_close(void)
{
    HANDLE h = CreateFileA("doc.bin", GENERIC_WRITE, FILE_SHARE_DELETE | FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    HANDLE h2 = CreateFileA("doc.bin", GENERIC_READ, FILE_SHARE_DELETE | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(h2 != INVALID_HANDLE_VALUE);                       /* not yet delete-pending */
    SetLastError(0);                                         /* the flag asks for DELETE: share delete needed */
    SCHECK(CreateFileA("doc.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(h);
    SCHECK(exists("doc.bin"));
    SetLastError(0);
    SCHECK(CreateFileA("doc.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h2);
    SCHECK(gone("doc.bin"));
    /* a read-only file cannot be opened DELETE_ON_CLOSE */
    h = CreateFileA("doc_ro.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    CloseHandle(h);
    SetFileAttributesA("doc_ro.bin", FILE_ATTRIBUTE_READONLY);
    SetLastError(0);
    SCHECK(CreateFileA("doc_ro.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetFileAttributesA("doc_ro.bin", FILE_ATTRIBUTE_NORMAL);
    DeleteFileA("doc_ro.bin");
    /* a non-empty directory opened DELETE_ON_CLOSE stays */
    CreateDirectoryA("docdir", NULL); make_file("docdir\\x.bin");
    h = CreateFileA("docdir", DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    SCHECK(exists("docdir"));
    DeleteFileA("docdir\\x.bin");
    h = CreateFileA("docdir", DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CloseHandle(h);
    SCHECK(gone("docdir"));
}

/* SetFileInformationByHandle FileDispositionInfo(Ex) (bug: per handle, no DELETE access check, no
 * delete-pending state, FileDispositionInfoEx unsupported) */
static void test_disposition(void)
{
    FILE_DISPOSITION_INFO di; FILE_DISPOSITION_INFO_EX dx;
    HANDLE h = CreateFileA("disp.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    di.DeleteFile = TRUE;
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_ACCESS_DENIED);   /* no DELETE */
    CloseHandle(h);
    SCHECK(exists("disp.bin"));
    /* set and reset */
    h = CreateFileA("disp.bin", GENERIC_WRITE | DELETE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && delete_pending(h));
    di.DeleteFile = FALSE;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && !delete_pending(h));
    CloseHandle(h);
    SCHECK(exists("disp.bin"));
    /* delete-pending: further opens fail with ERROR_ACCESS_DENIED, the last close deletes */
    h = CreateFileA("disp.bin", GENERIC_WRITE | DELETE, FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE h2 = CreateFileA("disp.bin", DELETE, FILE_SHARE_DELETE | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    di.DeleteFile = TRUE;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di));
    SCHECK(delete_pending(h2));                                /* the flag belongs to the file */
    SetLastError(0);
    SCHECK(CreateFileA("disp.bin", DELETE, FILE_SHARE_DELETE | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    SCHECK(!DeleteFileA("disp.bin") && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h);
    SCHECK(exists("disp.bin"));
    CloseHandle(h2);
    SCHECK(gone("disp.bin"));
    /* FileDispositionInfo(FALSE) does not undo FILE_FLAG_DELETE_ON_CLOSE; FILE_DISPOSITION_FLAG_ON_CLOSE does */
    h = CreateFileA("disp.bin", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    di.DeleteFile = FALSE;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di));
    CloseHandle(h);
    SCHECK(gone("disp.bin"));
    h = CreateFileA("disp.bin", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    dx.Flags = FILE_DISPOSITION_FLAG_ON_CLOSE;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx));
    CloseHandle(h);
    SCHECK(exists("disp.bin"));
    /* POSIX semantics: the name goes when that handle closes, the other handle keeps the file */
    h = CreateFileA("disp.bin", GENERIC_WRITE | DELETE, FILE_SHARE_DELETE | FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    h2 = CreateFileA("disp.bin", GENERIC_READ, FILE_SHARE_DELETE | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    dx.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx));
    CloseHandle(h);
    SCHECK(gone("disp.bin"));
    char b[8] = { 0 }; DWORD n;
    SCHECK(ReadFile(h2, b, 4, &n, NULL) && n == 0);           /* still a file: CREATE_ALWAYS left it empty */
    CloseHandle(h2);
    /* read-only: STATUS_CANNOT_DELETE (ERROR_ACCESS_DENIED), unless IGNORE_READONLY_ATTRIBUTE */
    h = CreateFileA("disp_ro.bin", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    SetFileAttributesA("disp_ro.bin", FILE_ATTRIBUTE_READONLY);
    di.DeleteFile = TRUE;
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_ACCESS_DENIED);
    dx.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx));
    CloseHandle(h);
    SCHECK(gone("disp_ro.bin"));
    /* a non-empty directory: ERROR_DIR_NOT_EMPTY */
    CreateDirectoryA("dispdir", NULL); make_file("dispdir\\f.bin");
    h = CreateFileA("dispdir", DELETE, FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_DIR_NOT_EMPTY);
    DeleteFileA("dispdir\\f.bin");
    SCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di));
    CloseHandle(h);
    SCHECK(gone("dispdir"));
    /* unknown and read-only classes */
    h = CreateFileA("disp2.bin", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    FILE_STANDARD_INFO si;
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileStandardInfo, &si, sizeof si) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, 2) && GetLastError() == ERROR_BAD_LENGTH);
    CloseHandle(h);
    DeleteFileA("disp2.bin");
}

static BOOL rename_by_handle(HANDLE h, int cls, DWORD flags, const WCHAR *to)
{
    BYTE buf[sizeof(FILE_RENAME_INFO) + 2 * MAX_PATH];
    FILE_RENAME_INFO *ri = (FILE_RENAME_INFO *)buf;
    memset(buf, 0, sizeof buf);
    ri->Flags = flags;
    ri->FileNameLength = (DWORD)wcslen(to) * 2;
    memcpy(ri->FileName, to, ri->FileNameLength);
    return SetFileInformationByHandle(h, cls, ri, sizeof buf);
}
/* MoveFileEx and FileRenameInfo(Ex) (bug: sharing ignored, an open target replaced, a handle without
 * DELETE access renamed the file) */
static void test_rename(void)
{
    make_file("ren_a.bin"); make_file("ren_b.bin");
    /* the replaced target must not be open */
    HANDLE t = CreateFileA("ren_b.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    SCHECK(!MoveFileExA("ren_a.bin", "ren_b.bin", MOVEFILE_REPLACE_EXISTING) && GetLastError() == ERROR_ACCESS_DENIED && exists("ren_a.bin"));
    SetLastError(0);
    SCHECK(!MoveFileExA("ren_a.bin", "ren_b.bin", 0) && GetLastError() == ERROR_ALREADY_EXISTS);
    CloseHandle(t);
    SCHECK(MoveFileExA("ren_a.bin", "ren_b.bin", MOVEFILE_REPLACE_EXISTING) && gone("ren_a.bin") && exists("ren_b.bin"));
    /* a source opened with FILE_SHARE_DELETE moves; the handle follows the file */
    HANDLE h = CreateFileA("ren_b.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(MoveFileA("ren_b.bin", "ren_c.bin") && exists("ren_c.bin"));
    char b[8] = { 0 }; DWORD n;
    SCHECK(ReadFile(h, b, 4, &n, NULL) && n == 4);
    CloseHandle(h);
    /* by handle: needs DELETE access */
    h = CreateFileA("ren_c.bin", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    SCHECK(!rename_by_handle(h, FileRenameInfo, 0, L"ren_d.bin") && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h);
    h = CreateFileA("ren_c.bin", GENERIC_READ | DELETE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(rename_by_handle(h, FileRenameInfo, 0, L"ren_d.bin") && gone("ren_c.bin") && exists("ren_d.bin"));   /* a bare name: same directory */
    WCHAR fullw[MAX_PATH]; GetFullPathNameW(L"ren_e.bin", MAX_PATH, fullw, NULL);
    SCHECK(rename_by_handle(h, FileRenameInfo, 0, fullw) && gone("ren_d.bin") && exists("ren_e.bin"));
    make_file("ren_f.bin");
    SetLastError(0);
    SCHECK(!rename_by_handle(h, FileRenameInfo, 0, L"ren_f.bin") && GetLastError() == ERROR_ALREADY_EXISTS);
    /* FileRenameInfoEx: a read-only target only with IGNORE_READONLY_ATTRIBUTE; an open target only
     * with POSIX semantics and when it shares delete */
    SetFileAttributesA("ren_f.bin", FILE_ATTRIBUTE_READONLY);
    SetLastError(0);
    SCHECK(!rename_by_handle(h, FileRenameInfoEx, FILE_RENAME_FLAG_REPLACE_IF_EXISTS, L"ren_f.bin") && GetLastError() == ERROR_ACCESS_DENIED);
    SCHECK(rename_by_handle(h, FileRenameInfoEx, FILE_RENAME_FLAG_REPLACE_IF_EXISTS | 0x40 /* IGNORE_READONLY_ATTRIBUTE */, L"ren_f.bin") && gone("ren_e.bin"));
    CloseHandle(h);
    make_file("ren_g.bin");
    h = CreateFileA("ren_g.bin", GENERIC_READ | DELETE, 0, NULL, OPEN_EXISTING, 0, NULL);
    t = CreateFileA("ren_f.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    SCHECK(!rename_by_handle(h, FileRenameInfoEx, FILE_RENAME_FLAG_REPLACE_IF_EXISTS, L"ren_f.bin") && GetLastError() == ERROR_ACCESS_DENIED);
    SCHECK(rename_by_handle(h, FileRenameInfoEx, FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS, L"ren_f.bin") && gone("ren_g.bin"));
    CloseHandle(t); CloseHandle(h);
    /* a directory is never replaced */
    CreateDirectoryA("ren_dir", NULL); make_file("ren_h.bin");
    SetLastError(0);
    SCHECK(!MoveFileExA("ren_h.bin", "ren_dir", MOVEFILE_REPLACE_EXISTING) && GetLastError() == ERROR_ACCESS_DENIED);
    RemoveDirectoryA("ren_dir"); DeleteFileA("ren_h.bin"); DeleteFileA("ren_f.bin");
    SetLastError(0);
    SCHECK(!MoveFileA("ren_missing.bin", "ren_x.bin") && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* CopyFile(Ex): share modes of other opens apply, the copy keeps the last-write time and the
 * read-only attribute, the progress routine sees the chunks and can cancel (bug: a raw copy that
 * ignored sharing, attributes and the progress routine) */
static int progress_calls; static DWORD progress_answer;
static DWORD WINAPI copy_progress(LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER ss, LARGE_INTEGER sd, DWORD stream, DWORD reason, HANDLE a, HANDLE b, void *data)
{
    (void)ss; (void)sd; (void)stream; (void)a; (void)b;
    if (data != (void *)0x1234) return PROGRESS_CANCEL;
    progress_calls++;
    if (reason == CALLBACK_CHUNK_FINISHED && done.QuadPart != total.QuadPart) return PROGRESS_CANCEL;
    return progress_answer;
}
static void test_copy_file(void)
{
    make_file("cp_src.bin");
    FILETIME old = { 0x12345000, 0x01d00000 };
    HANDLE h = CreateFileA("cp_src.bin", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFileTime(h, NULL, NULL, &old);
    SetLastError(0);
    SCHECK(!CopyFileA("cp_src.bin", "cp_dst.bin", FALSE) && GetLastError() == ERROR_SHARING_VIOLATION && gone("cp_dst.bin"));   /* open for writing, not sharing read */
    CloseHandle(h);
    SetLastError(0);
    SCHECK(!CopyFileA("cp_src.bin", "cp_src.bin", FALSE) && GetLastError() == ERROR_SHARING_VIOLATION);
    SetFileAttributesA("cp_src.bin", FILE_ATTRIBUTE_READONLY);
    SCHECK(CopyFileA("cp_src.bin", "cp_dst.bin", TRUE));
    SCHECK(GetFileAttributesA("cp_dst.bin") & FILE_ATTRIBUTE_READONLY);
    WIN32_FILE_ATTRIBUTE_DATA ad;
    SCHECK(GetFileAttributesExA("cp_dst.bin", GetFileExInfoStandard, &ad) && ad.ftLastWriteTime.dwHighDateTime == old.dwHighDateTime && ad.nFileSizeLow == 4);
    SetLastError(0);
    SCHECK(!CopyFileA("cp_src.bin", "cp_dst.bin", TRUE) && GetLastError() == ERROR_FILE_EXISTS);
    SetLastError(0);
    SCHECK(!CopyFileA("cp_src.bin", "cp_dst.bin", FALSE) && GetLastError() == ERROR_ACCESS_DENIED);   /* a read-only target */
    SetFileAttributesA("cp_dst.bin", FILE_ATTRIBUTE_NORMAL); DeleteFileA("cp_dst.bin");
    SetFileAttributesA("cp_src.bin", FILE_ATTRIBUTE_NORMAL);
    /* the progress routine: stream switch, then the chunk; PROGRESS_CANCEL removes the copy */
    progress_calls = 0; progress_answer = PROGRESS_CONTINUE;
    SCHECK(CopyFileExA("cp_src.bin", "cp_dst.bin", copy_progress, (void *)0x1234, NULL, 0) && progress_calls == 2 && exists("cp_dst.bin"));
    progress_calls = 0; progress_answer = PROGRESS_CANCEL;
    SetLastError(0);
    SCHECK(!CopyFileExW(L"cp_src.bin", L"cp_dst2.bin", copy_progress, (void *)0x1234, NULL, 0) && GetLastError() == ERROR_REQUEST_ABORTED && gone("cp_dst2.bin"));
    BOOL cancel = TRUE;
    SetLastError(0);
    SCHECK(!CopyFileExW(L"cp_src.bin", L"cp_dst2.bin", NULL, NULL, &cancel, 0) && GetLastError() == ERROR_REQUEST_ABORTED && gone("cp_dst2.bin"));
    SetLastError(0);
    SCHECK(!CopyFileA("cp_missing.bin", "cp_dst2.bin", FALSE) && GetLastError() == ERROR_FILE_NOT_FOUND);
    DeleteFileA("cp_src.bin"); DeleteFileA("cp_dst.bin");
}

/* path edge cases. A trailing backslash names a directory: an existing directory opens only with
 * FILE_FLAG_BACKUP_SEMANTICS (ERROR_PATH_NOT_FOUND otherwise), a file is ERROR_INVALID_NAME (bug:
 * the backslash was dropped and the directory or file opened). The last path element loses trailing
 * dots and spaces, an inner element one trailing dot, and "..", "." go lexically (bug: taken
 * literally, "file." was another file and "missing\..\x" failed); \\?\ paths stay as they are. */
static void test_path_edges(void)
{
    SCHECK(CreateDirectoryA("pe_dir", NULL));
    make_file("pe_dir\\f.bin");
    HANDLE h;
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    h = CreateFileA("pe_dir\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\f.bin\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\nothere\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\new.bin\\", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME && gone("pe_dir\\new.bin"));
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir", GENERIC_READ, 3, NULL, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS);
    /* trailing dots and spaces */
    h = CreateFileA("pe_dir\\f.bin. . ", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    SCHECK(CreateDirectoryA("pe_sub.", NULL) && exists("pe_sub") && exists("pe_sub."));
    make_file("pe_sub.\\g.bin");                               /* an inner element loses one dot */
    SCHECK(exists("pe_sub\\g.bin"));
    SetLastError(0);
    SCHECK(GetFileAttributesA("pe_sub..\\g.bin") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND);
    SCHECK(exists("pe_sub "));
    SetLastError(0);
    SCHECK(GetFileAttributesA("pe_sub \\g.bin") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND);   /* spaces stay inside */
    /* "." and ".." are lexical */
    SCHECK(exists("pe_missing\\..\\pe_dir\\.\\f.bin"));
    SCHECK(exists("C:\\..\\..\\windows"));
    SCHECK(DeleteFileA("pe_nothing\\..\\pe_sub\\g.bin.") && gone("pe_sub\\g.bin"));
    /* \\?\ is verbatim */
    char full[MAX_PATH], v[MAX_PATH + 8];
    GetFullPathNameA("pe_dir\\f.bin", MAX_PATH, full, NULL);
    snprintf(v, sizeof v, "\\\\?\\%s", full);
    SCHECK(exists(v));
    strcat(v, ".");
    SCHECK(gone(v));
    DeleteFileA("pe_dir\\f.bin"); RemoveDirectoryA("pe_dir"); RemoveDirectoryA("pe_sub");
}

/* a running image (the EXE, a loaded DLL): no open may write it (ERROR_SHARING_VIOLATION), it cannot be
 * deleted or replaced (ERROR_ACCESS_DENIED), but it can be renamed; FreeLibrary frees it (bug:
 * running images could be overwritten and deleted) */
static void test_running_image(void)
{
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    SetLastError(0);
    SCHECK(CreateFileA(self, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    SetLastError(0);
    SCHECK(!DeleteFileA(self) && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE h = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);   /* reading is fine */
    SCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    if (GetFileAttributesA("fakedll.dll") == INVALID_FILE_ATTRIBUTES) { printf("running image: fakedll.dll missing\n"); sfails++; return; }
    SCHECK(CopyFileA("fakedll.dll", "img_a.dll", FALSE));
    HMODULE m = LoadLibraryA(".\\img_a.dll");
    SCHECK(m != NULL);
    SetLastError(0);
    SCHECK(CreateFileA("img_a.dll", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    SetLastError(0);
    SCHECK(CreateFileA("img_a.dll", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    SCHECK(!DeleteFileA("img_a.dll") && GetLastError() == ERROR_ACCESS_DENIED && exists("img_a.dll"));
    h = CreateFileA("img_a.dll", GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
    FILE_DISPOSITION_INFO di = { TRUE };
    SetLastError(0);
    SCHECK(!SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h);
    make_file("img_b.dll");
    SetLastError(0);
    SCHECK(!MoveFileExA("img_b.dll", "img_a.dll", MOVEFILE_REPLACE_EXISTING) && GetLastError() == ERROR_ACCESS_DENIED);
    SCHECK(MoveFileA("img_a.dll", "img_c.dll") && exists("img_c.dll"));   /* renaming a running image is allowed */
    SCHECK(FreeLibrary(m));
    SCHECK(DeleteFileA("img_c.dll") && DeleteFileA("img_b.dll"));
}

int main(int argc, char **argv) {
    if (argc > 1 && (!strncmp(argv[1], "share-", 6) || !strcmp(argv[1], "lock-try"))) return share_child(argc, argv);
    char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp); printf("temp=%s\n", tmp);
    CreateDirectoryA("C:\\titania_test", NULL);
    HANDLE h = CreateFileA("C:\\titania_test\\Data.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("create failed %lu\n", GetLastError()); return 1; }
    DWORD w; WriteFile(h, "hello file\n", 11, &w, NULL); CloseHandle(h);
    h = CreateFileA("c:\\TITANIA_TEST\\data.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); /* case-insensitive */
    if (h == INVALID_HANDLE_VALUE) { printf("open (case-insensitive) failed %lu\n", GetLastError()); return 1; }
    char buf[32] = {0}; DWORD r; ReadFile(h, buf, sizeof buf - 1, &r, NULL);
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz); CloseHandle(h);
    printf("read %lu bytes: %s size=%lld\n", r, buf, sz.QuadPart);
    WIN32_FIND_DATAA fd; HANDLE f = FindFirstFileA("C:\\titania_test\\*", &fd); int n = 0;
    if (f != INVALID_HANDLE_VALUE) { do { printf("  found: %s\n", fd.cFileName); n++; } while (FindNextFileA(f, &fd)); FindClose(f); }
    printf("attrs=%lx\n", GetFileAttributesA("C:\\titania_test\\data.txt"));
    DeleteFileA("C:\\titania_test\\data.txt"); RemoveDirectoryA("C:\\titania_test");
    printf("after delete attrs=%lx\n", GetFileAttributesA("C:\\titania_test\\data.txt"));
    FILE *fp = fopen("crt_test.txt", "w"); fprintf(fp, "crt %d\n", 5); fclose(fp);
    fp = fopen("crt_test.txt", "r"); char line[32]; fgets(line, sizeof line, fp); fclose(fp); remove("crt_test.txt");
    printf("crt line: %s", line);
    /* ReplaceFile (VKD3D-Proton commits its pipeline cache with it), with and without backup */
    int ok2 = 1;
    #define WRITE(name, text) do { HANDLE h_ = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w_; WriteFile(h_, text, sizeof text - 1, &w_, NULL); CloseHandle(h_); } while (0)
    #define CONTENT(name, out) do { HANDLE h_ = CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD r_ = 0; out[0] = 0; if (h_ != INVALID_HANDLE_VALUE) { ReadFile(h_, out, 15, &r_, NULL); out[r_] = 0; CloseHandle(h_); } } while (0)
    char c1[16];
    WRITE("rf_old.txt", "old"); WRITE("rf_new.txt", "new");
    if (!ReplaceFileA("rf_old.txt", "rf_new.txt", "rf_bak.txt", 0, NULL, NULL)) { printf("ReplaceFileA failed %lu\n", GetLastError()); ok2 = 0; }
    CONTENT("rf_old.txt", c1); if (strcmp(c1, "new")) { printf("replaced content '%s'\n", c1); ok2 = 0; }
    CONTENT("rf_bak.txt", c1); if (strcmp(c1, "old")) { printf("backup content '%s'\n", c1); ok2 = 0; }
    if (GetFileAttributesA("rf_new.txt") != INVALID_FILE_ATTRIBUTES) { printf("replacement still exists\n"); ok2 = 0; }
    WRITE("rf_new.txt", "v3");
    if (!ReplaceFileW(L"rf_old.txt", L"rf_new.txt", NULL, 0, NULL, NULL)) { printf("ReplaceFileW failed %lu\n", GetLastError()); ok2 = 0; }
    CONTENT("rf_old.txt", c1); if (strcmp(c1, "v3")) { printf("replaced content '%s'\n", c1); ok2 = 0; }
    if (ReplaceFileA("rf_missing.txt", "rf_old.txt", NULL, 0, NULL, NULL) || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("ReplaceFile on a missing file\n"); ok2 = 0; }
    DeleteFileA("rf_old.txt"); DeleteFileA("rf_bak.txt");
    /* NtWriteFile / NtReadFile: sequential, positioned (ByteOffset), end-of-file status */
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *nt_io_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_io_fn nt_write = (nt_io_fn)GetProcAddress(ntdll, "NtWriteFile"), nt_read = (nt_io_fn)GetProcAddress(ntdll, "NtReadFile");
    if (!nt_write || !nt_read) { printf("NtWriteFile/NtReadFile missing\n"); ok2 = 0; }
    else {
        HANDLE nf = CreateFileA("nt_io.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        IOSB io = { 0 }; LARGE_INTEGER off; char rb[16] = { 0 };
        LONG st = nt_write(nf, NULL, NULL, NULL, &io, "hello world", 11, NULL, NULL);
        if (st || io.Status || io.Information != 11) { printf("NtWriteFile %#lx %lu\n", st, (unsigned long)io.Information); ok2 = 0; }
        off.QuadPart = 6;
        st = nt_write(nf, NULL, NULL, NULL, &io, "W", 1, &off, NULL);                  /* positioned: "hello World" */
        off.QuadPart = 0;
        st |= nt_read(nf, NULL, NULL, NULL, &io, rb, sizeof rb - 1, &off, NULL);
        if (st || io.Information != 11 || strcmp(rb, "hello World")) { printf("NtReadFile '%s' %lu\n", rb, (unsigned long)io.Information); ok2 = 0; }
        off.QuadPart = 11;
        st = nt_read(nf, NULL, NULL, NULL, &io, rb, 4, &off, NULL);
        if (st != (LONG)0xC0000011 /* STATUS_END_OF_FILE */ || io.Information) { printf("NtReadFile at EOF %#lx\n", st); ok2 = 0; }
        CloseHandle(nf); DeleteFileA("nt_io.txt");
    }
    /* QueryFullProcessImageName matches GetModuleFileName(NULL) */
    WCHAR img[MAX_PATH], mod[MAX_PATH]; DWORD isz = MAX_PATH, tiny = 3;
    GetModuleFileNameW(NULL, mod, MAX_PATH);
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0, img, &isz) || wcscmp(img, mod) || isz != wcslen(mod)) { printf("QueryFullProcessImageNameW '%ls' %lu\n", img, isz); ok2 = 0; }
    if (QueryFullProcessImageNameW(GetCurrentProcess(), 0, img, &tiny) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) { printf("QueryFullProcessImageNameW small buffer\n"); ok2 = 0; }
    /* volume roots and on-disk sizes */
    WCHAR vol[MAX_PATH];
    if (!GetVolumePathNameW(L"C:\\windows\\system32\\x.dll", vol, MAX_PATH) || wcscmp(vol, L"C:\\")) { printf("GetVolumePathNameW '%ls'\n", vol); ok2 = 0; }
    if (!GetVolumePathNameW(L"\\\\srv\\share\\dir\\f", vol, MAX_PATH) || wcscmp(vol, L"\\\\srv\\share\\")) { printf("GetVolumePathNameW UNC '%ls'\n", vol); ok2 = 0; }
    HANDLE cf = CreateFileA("csize.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD cw; WriteFile(cf, "0123456789", 10, &cw, NULL); CloseHandle(cf);
    DWORD chi = 1;
    if (GetCompressedFileSizeW(L"csize.txt", &chi) != 10 || chi) { printf("GetCompressedFileSizeW\n"); ok2 = 0; }
    if (GetCompressedFileSizeW(L"no-such-file.txt", NULL) != INVALID_FILE_SIZE || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("GetCompressedFileSizeW missing\n"); ok2 = 0; }
    DeleteFileA("csize.txt");
    /* a root-relative path takes the current directory's drive (bug: always C:; the tests run on Z:) */
    {
        WCHAR cwd[MAX_PATH], full[MAX_PATH], *fp = NULL;
        GetCurrentDirectoryW(MAX_PATH, cwd);
        DWORD fl = GetFullPathNameW(L"\\rootrel\\x.txt", MAX_PATH, full, &fp);
        if (fl != 16 || full[0] != cwd[0] || wcscmp(full + 1, L":\\rootrel\\x.txt") || fp != full + 11) { printf("GetFullPathNameW root-relative '%ls'\n", full); ok2 = 0; }
        char fa[MAX_PATH], ca[MAX_PATH];
        GetCurrentDirectoryA(MAX_PATH, ca);
        if (GetFullPathNameA("\\a\\..\\b", MAX_PATH, fa, NULL) != 4 || fa[0] != ca[0] || strcmp(fa + 1, ":\\b")) { printf("GetFullPathNameA root-relative '%s'\n", fa); ok2 = 0; }
    }
    int rf = test_locks_attrs_times();
    rf |= test_lock_ranges();
    rf |= test_lock_cross_process();
    rf |= test_sync_handle_overlapped_offset();
    rf |= test_set_file_pointer_errors();
    test_share_matrix();
    test_share_cross_process();
    test_delete_open_file();
    test_delete_on_close();
    test_disposition();
    test_rename();
    test_copy_file();
    test_path_edges();
    test_running_image();
    rf |= sfails;
    printf("%s\n", strcmp(buf, "hello file\n") == 0 && n >= 1 && ok2 && !rf ? "FILES OK" : "FILES FAIL");
    return 0;
}
