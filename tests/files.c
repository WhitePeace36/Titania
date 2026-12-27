#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parts.h"
#include <windows.h>
#include <io.h>
#include <sys/stat.h>
#include <lzexpand.h>
#include <oleauto.h>
#include <errno.h>
#include <fcntl.h>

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
    /* MoveFileEx with NULL new name fails with ERROR_PATH_NOT_FOUND unless MOVEFILE_DELAY_UNTIL_REBOOT is set;
     * with MOVEFILE_DELAY_UNTIL_REBOOT it queues into PendingFileRenameOperations and keeps the file until reboot. */
    HANDLE mf = CreateFileA("mvdel.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(mf);
    RCHECK(!MoveFileExA("mvdel.bin", NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND && GetFileAttributesA("mvdel.bin") != INVALID_FILE_ATTRIBUTES);
    RCHECK(MoveFileExA("mvdel.bin", NULL, MOVEFILE_DELAY_UNTIL_REBOOT) && GetFileAttributesA("mvdel.bin") != INVALID_FILE_ATTRIBUTES);
    RCHECK(!MoveFileExA("mvdel.bin", "mvdel2.bin", MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_COPY_ALLOWED) && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        HKEY hsm = NULL;
        RCHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ | KEY_WRITE, &hsm) == ERROR_SUCCESS);
        if (hsm) {
            WCHAR pfr[1024] = { 0 };
            DWORD typ = 0, cb = sizeof(pfr);
            RCHECK(RegQueryValueExW(hsm, L"PendingFileRenameOperations", NULL, &typ, (BYTE *)pfr, &cb) == ERROR_SUCCESS && typ == REG_MULTI_SZ && wcsstr(pfr, L"mvdel.bin") != NULL);
            RegDeleteValueW(hsm, L"PendingFileRenameOperations");
            RegCloseKey(hsm);
        }
    }
    RCHECK(DeleteFileA("mvdel.bin"));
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
/* Audit #20: Offset = OffsetHigh = 0xFFFFFFFF (FILE_WRITE_TO_END_OF_FILE) appends through WriteFile on a synchronous and an
 * overlapped handle and through WriteFileEx (bug: ERROR_INVALID_PARAMETER, or the data over offset 0); FILE_APPEND_DATA-only
 * handles of two threads append atomically (bug: seek to the end, then write: records lost); CreateFile2 keeps
 * dwFileAttributes (bug: only dwFileFlags was passed); SetFileTime of 2050 (bug: i386 wrapped it to 1914) */
static DWORD wend_err = ~0u, wend_n;
static VOID WINAPI wend_done(DWORD e, DWORD n, OVERLAPPED *o) { (void)o; wend_err = e; wend_n = n; }
static BOOL wend_write(HANDLE h, const char *b, DWORD off, DWORD offh)
{
    OVERLAPPED o = { 0 };
    o.Offset = off; o.OffsetHigh = offh; o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD n = 0, len = (DWORD)strlen(b);
    BOOL ok = WriteFile(h, b, len, &n, &o) || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(h, &o, &n, TRUE));
    CloseHandle(o.hEvent);
    return ok && n == len;
}
static int wend_is(const char *p, const char *want)
{
    char b[64] = { 0 }; DWORD n = 0;
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, b, sizeof b - 1, &n, NULL);
    CloseHandle(h);
    if (strcmp(b, want)) printf("  wend: '%s', want '%s'\n", b, want);
    return !strcmp(b, want);
}
enum { APPEND_RECS = 2000, TO_END = 0x100 };
/* a FILE_APPEND_DATA handle; TO_END: a GENERIC_WRITE handle and OVERLAPPED 0xFFFFFFFF:FFFFFFFF ('a' overlapped, 'b' synchronous) */
static DWORD WINAPI append_thread(void *p)
{
    ULONG_PTR m = (ULONG_PTR)p; char c = (char)m;
    HANDLE h = CreateFileA("append.bin", m & TO_END ? GENERIC_WRITE : FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           (m & TO_END) && c == 'a' ? FILE_FLAG_OVERLAPPED : 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    char rec[17]; memset(rec, c, 15); rec[15] = '\n'; rec[16] = 0;
    DWORD n, bad = 0;
    for (int i = 0; i < APPEND_RECS; i++) if (m & TO_END ? !wend_write(h, rec, ~0u, ~0u) : !WriteFile(h, rec, 16, &n, NULL) || n != 16) bad++;
    CloseHandle(h);
    return bad;
}
static int test_write_to_end(void)
{
    for (int k = 0; k < 3; k++) {   /* synchronous WriteFile, overlapped WriteFile, overlapped WriteFileEx */
        HANDLE h = CreateFileA("wend.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, k ? FILE_FLAG_OVERLAPPED : 0, NULL);
        RCHECK(h != INVALID_HANDLE_VALUE);
        RCHECK(wend_write(h, "AAAA", 0, 0));
        if (k < 2) RCHECK(wend_write(h, "BB", ~0u, ~0u) && wend_write(h, "C", ~0u, ~0u));
        else {
            OVERLAPPED o = { 0 };
            o.Offset = o.OffsetHigh = ~0u;
            wend_err = ~0u;
            RCHECK(WriteFileEx(h, "BBC", 3, &o, wend_done) && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && wend_err == 0 && wend_n == 3);
        }
        if (!k) RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 7);   /* a synchronous handle's pointer: after the write */
        CloseHandle(h);
        RCHECK(wend_is("wend.bin", "AAAABBC"));
    }
    /* a synchronous WriteFileEx (the positioned fallback) */
    HANDLE h = CreateFileA("wend.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "AAAA", 4, &n, NULL));
    OVERLAPPED o = { 0 };
    o.Offset = o.OffsetHigh = ~0u;
    wend_err = ~0u;
    RCHECK(WriteFileEx(h, "BB", 2, &o, wend_done) && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && wend_err == 0 && wend_n == 2);
    CloseHandle(h);
    RCHECK(wend_is("wend.bin", "AAAABB"));
    DeleteFileA("wend.bin");

    /* FILE_APPEND_DATA only: every write at the end (also one with an offset), two writers lose nothing */
    h = CreateFileA("append.bin", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    h = CreateFileA("append.bin", FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "xy", 2, &n, NULL) && wend_write(h, "z", 0, 0));
    SetLastError(0);
    char rb[4];
    RCHECK(!ReadFile(h, rb, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);   /* misuse: no read access */
    CloseHandle(h);
    RCHECK(wend_is("append.bin", "xyz"));
    /* two writers to the end (also through 0xFFFFFFFF:FFFFFFFF offsets, the bug: the end read, then written, lost records) */
    for (ULONG_PTR mode = 0; mode <= TO_END; mode += TO_END) {
        h = CreateFileA("append.bin", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, TRUNCATE_EXISTING, 0, NULL);
        RCHECK(h != INVALID_HANDLE_VALUE);
        CloseHandle(h);
        HANDLE t[2] = { CreateThread(NULL, 0, append_thread, (void *)(mode | 'a'), 0, NULL), CreateThread(NULL, 0, append_thread, (void *)(mode | 'b'), 0, NULL) };
        RCHECK(t[0] && t[1] && WaitForMultipleObjects(2, t, TRUE, 60000) == WAIT_OBJECT_0);
        for (int i = 0; i < 2; i++) { DWORD c = 1; RCHECK(GetExitCodeThread(t[i], &c) && c == 0); CloseHandle(t[i]); }
        static char all[2 * APPEND_RECS * 16 + 1];
        h = CreateFileA("append.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        n = 0;
        RCHECK(h != INVALID_HANDLE_VALUE && ReadFile(h, all, sizeof all, &n, NULL));
        CloseHandle(h);
        int recs[2] = { 0, 0 }, torn = 0;
        for (DWORD i = 0; i + 16 <= n; i += 16) {
            char c = all[i];
            int same = (c == 'a' || c == 'b') && all[i + 15] == '\n';
            for (int j = 1; j < 15 && same; j++) same = all[i + j] == c;
            if (same) recs[c - 'a']++; else torn++;
        }
        if (n != sizeof all - 1 || torn || recs[0] != APPEND_RECS || recs[1] != APPEND_RECS)
            printf("  append (mode %#lx): %lu bytes, a %d b %d torn %d\n", (unsigned long)mode, n, recs[0], recs[1], torn);
        RCHECK(n == sizeof all - 1 && !torn && recs[0] == APPEND_RECS && recs[1] == APPEND_RECS);
    }
    DeleteFileA("append.bin");

    /* CreateFile2: dwFileAttributes are the new file's (success), CREATE_NEW again fails (failure) */
    typedef struct { DWORD dwSize, dwFileAttributes, dwFileFlags, dwSecurityQosFlags; void *lpSA; HANDLE hTpl; } CF2_EXT;
    HANDLE (WINAPI *pCF2)(LPCWSTR, DWORD, DWORD, DWORD, CF2_EXT *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateFile2");
    RCHECK(pCF2 != NULL);
    if (pCF2) {
        CF2_EXT ep = { sizeof ep, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN, 0, 0, NULL, NULL };
        DeleteFileW(L"cf2attr.bin");
        h = pCF2(L"cf2attr.bin", GENERIC_WRITE, 0, CREATE_NEW, &ep);
        RCHECK(h != INVALID_HANDLE_VALUE);
        CloseHandle(h);
        DWORD a = GetFileAttributesW(L"cf2attr.bin");
        RCHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_READONLY) && (a & FILE_ATTRIBUTE_HIDDEN));
        SetLastError(0);
        RCHECK(pCF2(L"cf2attr.bin", GENERIC_READ, 0, CREATE_NEW, &ep) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS);
        SetFileAttributesW(L"cf2attr.bin", FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(L"cf2attr.bin");
    }

    /* SetFileTime of 2050-01-01: kept (x64), never wrapped to before 2038 (i386 with its 32-bit time_t saturates) */
    const ULONGLONG t2050 = (2524608000ull + 11644473600ull) * 10000000ull, t2038 = (0x7FFFFFFFull + 11644473600ull) * 10000000ull;
    FILETIME w = { (DWORD)t2050, (DWORD)(t2050 >> 32) }, got = { 0, 0 };
    h = CreateFileA("ft2050.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE && SetFileTime(h, NULL, NULL, &w) && GetFileTime(h, NULL, NULL, &got));
    ULONGLONG g = (ULONGLONG)got.dwHighDateTime << 32 | got.dwLowDateTime;
    if (g != t2050) printf("  SetFileTime 2050: got %#llx\n", g);
    RCHECK(sizeof(void *) == 8 ? g == t2050 : g >= t2038 && g <= t2050);
    /* NtSetInformationFile(FileBasicInformation) before 1970 (1965-01-01 00:00:00.5): kept exactly, also on i386 (bug: the
     * negative nanoseconds failed futimens and the call still succeeded) */
    LONG (WINAPI *nsif)(HANDLE, ULONG_PTR *, void *, ULONG, int) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
    const LONGLONG t1965 = (11644473600LL - 157766400LL) * 10000000LL + 5000000LL;
    LONGLONG bi[5] = { 0, 0, t1965, 0, 0 };   /* FILE_BASIC_INFORMATION: only LastWriteTime (0: unchanged) */
    ULONG_PTR iosb[2] = { 1, 1 };
    RCHECK(nsif && nsif(h, iosb, bi, sizeof bi, 4 /* FileBasicInformation */) == 0 && iosb[0] == 0);
    got.dwLowDateTime = got.dwHighDateTime = 0;
    RCHECK(GetFileTime(h, NULL, NULL, &got));
    g = (ULONGLONG)got.dwHighDateTime << 32 | got.dwLowDateTime;
    if (g != (ULONGLONG)t1965) printf("  NtSetInformationFile 1965: got %#llx\n", g);
    RCHECK(g == (ULONGLONG)t1965);
    CloseHandle(h);
    DeleteFileA("ft2050.bin");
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
    RCHECK(!LockFile(a, 0, 0x10000000, 1, 0xf0000000) && GetLastError() == 307 /* ERROR_INVALID_LOCK_RANGE */);
    SetLastError(0);
    RCHECK(!LockFile(a, ~0u, ~0u, 2, 0) && GetLastError() == 307 /* ERROR_INVALID_LOCK_RANGE */);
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
    /* closing the handle ends a waiting lock with STATUS_RANGE_NOT_LOCKED (sweep120_win26100_{x64,x86}.tsv 26-29, lastclose.LockFileEx.*) */
    RCHECK(LockFile(a, 900, 0, 10, 0));
    ResetEvent(po.hEvent);
    RCHECK(!LockFileEx(ovh, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &po) && GetLastError() == ERROR_IO_PENDING);
    CloseHandle(ovh);
    RCHECK(WaitForSingleObject(po.hEvent, 3000) == WAIT_OBJECT_0 && po.Internal == 0xC000007E);
    RCHECK(GetQueuedCompletionStatus(port, &qn, &key, &qo, 3000) == FALSE && qo == &po && GetLastError() == ERROR_NOT_LOCKED);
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
/* byte-range locks are mandatory for transfers (bug: ReadFile/WriteFile ignored every lock, in this process and
 * others): a read may not enter another owner's exclusive lock, a write may not enter another owner's exclusive
 * lock nor any shared lock (its own too); nothing moves, the file pointer stays, nothing completes */
static int io_apc_calls;
static VOID CALLBACK io_apc(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; io_apc_calls++; }
static BOOL rd(HANDLE h, DWORD off, DWORD n, DWORD *got)
{
    static char buf[4096]; OVERLAPPED o = { 0 }; o.Offset = off;
    *got = 0xdead;
    return ReadFile(h, buf, n, got, &o);
}
static BOOL wr(HANDLE h, DWORD off, DWORD n, DWORD *put)
{
    static char buf[4096]; OVERLAPPED o = { 0 }; o.Offset = off;
    *put = 0xdead;
    return WriteFile(h, buf, n, put, &o);
}
static int test_lock_io(void)
{
    int before = rfails;
    DWORD n;
    char buf[1000] = { 0 };
    HANDLE a = CreateFileA("lockio.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE b = CreateFileA("lockio.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    RCHECK(WriteFile(a, buf, sizeof buf, &n, NULL) && n == sizeof buf);
    /* exclusive: the owner reads and writes, another handle neither */
    RCHECK(LockFile(a, 100, 0, 50, 0));
    SetLastError(0);
    RCHECK(!rd(b, 120, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0);
    SetLastError(0);
    RCHECK(!rd(b, 50, 60, &n) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0);    /* overlaps its start */
    SetLastError(0);
    RCHECK(!rd(b, 149, 2, &n) && GetLastError() == ERROR_LOCK_VIOLATION);              /* its last byte */
    RCHECK(rd(b, 0, 100, &n) && n == 100);                                              /* ends where it starts */
    RCHECK(rd(b, 150, 10, &n) && n == 10);                                              /* starts at its end */
    RCHECK(rd(b, 120, 0, &n) && n == 0);                                                /* zero bytes: not checked */
    RCHECK(wr(b, 120, 0, &n) && n == 0);
    SetLastError(0);
    RCHECK(!wr(b, 120, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0);
    RCHECK(rd(a, 120, 10, &n) && n == 10 && wr(a, 120, 10, &n) && n == 10);
    HANDLE dup = NULL;                                                                  /* a duplicate is the owner too */
    RCHECK(DuplicateHandle(GetCurrentProcess(), a, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    RCHECK(rd(dup, 120, 10, &n) && n == 10 && wr(dup, 120, 10, &n));
    CloseHandle(dup);
    /* at the file pointer: it stays where it was */
    RCHECK(SetFilePointer(b, 140, NULL, FILE_BEGIN) == 140);
    SetLastError(0);
    RCHECK(!ReadFile(b, buf, 20, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0);
    SetLastError(0);
    RCHECK(!WriteFile(b, buf, 20, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(SetFilePointer(b, 0, NULL, FILE_CURRENT) == 140);
    RCHECK(SetFilePointer(b, 150, NULL, FILE_BEGIN) == 150 && ReadFile(b, buf, 20, &n, NULL) && n == 20);
    /* the C runtime goes through ReadFile */
    {
        int fd = _open_osfhandle((intptr_t)b, _O_BINARY);
        RCHECK(fd >= 0 && _lseek(fd, 130, SEEK_SET) == 130);
        RCHECK(_read(fd, buf, 10) == -1);
        RCHECK(_lseek(fd, 0, SEEK_CUR) == 130);
        _lseek(fd, 0, SEEK_SET);   /* fd owns b now: closed below with _close */
        RCHECK(UnlockFile(a, 100, 0, 50, 0));
        RCHECK(_lseek(fd, 130, SEEK_SET) == 130 && _read(fd, buf, 10) == 10);
        _close(fd);
    }
    b = CreateFileA("lockio.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(rd(b, 120, 10, &n) && n == 10 && wr(b, 120, 10, &n) && n == 10);            /* unlocked */
    /* shared: everybody reads, nobody writes, the holder neither */
    OVERLAPPED o = { 0 };
    o.Offset = 300;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));
    RCHECK(rd(a, 300, 10, &n) && rd(b, 305, 10, &n));
    SetLastError(0);
    RCHECK(!wr(a, 305, 1, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    SetLastError(0);
    RCHECK(!wr(b, 295, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    /* a shared lock on top of the holder's exclusive one: still no writes, reads by the holder only */
    RCHECK(LockFile(a, 400, 0, 10, 0));
    o.Offset = 400;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));
    RCHECK(rd(a, 400, 10, &n));
    SetLastError(0);
    RCHECK(!rd(b, 400, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    SetLastError(0);
    RCHECK(!wr(a, 400, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFile(a, 400, 0, 10, 0));                                               /* the exclusive one goes */
    RCHECK(rd(b, 400, 10, &n));
    RCHECK(UnlockFileEx(a, 0, 10, 0, &o) && wr(b, 400, 10, &n));
    o.Offset = 300;
    RCHECK(UnlockFileEx(a, 0, 10, 0, &o) && wr(a, 305, 1, &n) && wr(b, 300, 10, &n));
    /* zero-length: a transfer strictly containing its offset conflicts */
    RCHECK(LockFile(a, 500, 0, 0, 0));
    SetLastError(0);
    RCHECK(!wr(b, 495, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(wr(b, 500, 10, &n) && wr(b, 490, 10, &n));
    RCHECK(UnlockFile(a, 500, 0, 0, 0) && wr(b, 495, 10, &n));
    /* an overlapped handle: a read is pending and completes with STATUS_FILE_LOCK_CONFLICT, event and packet; a write fails at once,
     * no event, no completion packet, no routine (10.0.26100: own-tests of this function, sweep371 q1440.ovl.locked.*) */
    HANDLE c = CreateFileA("lockio.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE port = CreateIoCompletionPort(c, NULL, 7, 0);
    RCHECK(c != INVALID_HANDLE_VALUE && port);
    RCHECK(LockFile(a, 600, 0, 10, 0));
    OVERLAPPED co = { 0 };
    co.Offset = 600; co.hEvent = CreateEventA(NULL, TRUE, TRUE, NULL);
    SetLastError(0);
    RCHECK(!ReadFile(c, buf, 10, &n, &co) && GetLastError() == ERROR_IO_PENDING && n == 0);
    RCHECK(WaitForSingleObject(co.hEvent, 5000) == WAIT_OBJECT_0);
    RCHECK(!GetOverlappedResult(c, &co, &n, TRUE) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0 && (DWORD)co.Internal == 0xC0000054);
    SetLastError(0);
    RCHECK(!WriteFile(c, buf, 10, &n, &co) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(WaitForSingleObject(co.hEvent, 0) == WAIT_TIMEOUT);
    DWORD pn; ULONG_PTR key; OVERLAPPED *po;
    RCHECK(!GetQueuedCompletionStatus(port, &pn, &key, &po, 1000) && po == &co && key == 7 && pn == 0 && GetLastError() == ERROR_LOCK_VIOLATION);   /* the read's */
    RCHECK(!GetQueuedCompletionStatus(port, &pn, &key, &po, 0) && !po && GetLastError() == WAIT_TIMEOUT);
    io_apc_calls = 0;
    SetLastError(0);
    RCHECK(!ReadFileEx(c, buf, 10, &co, io_apc) && GetLastError() == ERROR_LOCK_VIOLATION);
    SetLastError(0);
    RCHECK(!WriteFileEx(c, buf, 10, &co, io_apc) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(SleepEx(0, TRUE) == 0 && io_apc_calls == 0);
    RCHECK(UnlockFile(a, 600, 0, 10, 0));
    RCHECK(ReadFile(c, buf, 10, &n, &co) || GetLastError() == ERROR_IO_PENDING);
    RCHECK(GetOverlappedResult(c, &co, &n, TRUE) && n == 10);
    RCHECK(GetQueuedCompletionStatus(port, &pn, &key, &po, 1000) && po == &co && key == 7);
    CloseHandle(co.hEvent); CloseHandle(port); CloseHandle(c);
    /* append-only: the transfer is at the end of the file */
    HANDLE ap = CreateFileA("lockio.bin", FILE_APPEND_DATA, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(ap != INVALID_HANDLE_VALUE);
    RCHECK(LockFile(a, 1000, 0, 100, 0));
    SetLastError(0);
    RCHECK(!WriteFile(ap, buf, 10, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION && GetFileSize(a, NULL) == 1000);
    RCHECK(UnlockFile(a, 1000, 0, 100, 0) && WriteFile(ap, buf, 10, &n, NULL) && GetFileSize(a, NULL) == 1010);
    CloseHandle(ap);
    /* NtReadFile/NtWriteFile: STATUS_FILE_LOCK_CONFLICT */
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *nt_io_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_io_fn nt_read = (nt_io_fn)GetProcAddress(ntdll, "NtReadFile"), nt_write = (nt_io_fn)GetProcAddress(ntdll, "NtWriteFile");
    RCHECK(LockFile(a, 700, 0, 10, 0));
    IOSB io; LARGE_INTEGER off; off.QuadPart = 700;
    io.Status = 0x1234; io.Information = 77;
    RCHECK(nt_read(b, NULL, NULL, NULL, &io, buf, 10, &off, NULL) == (LONG)0xC0000054);
    RCHECK(nt_write(b, NULL, NULL, NULL, &io, buf, 10, &off, NULL) == (LONG)0xC0000054);
    RCHECK(nt_read(a, NULL, NULL, NULL, &io, buf, 10, &off, NULL) == 0 && io.Information == 10);
    /* closing the owner releases its locks for the transfers of others */
    CloseHandle(a);
    RCHECK(rd(b, 700, 10, &n) && wr(b, 700, 10, &n));
    CloseHandle(b);
    DeleteFileA("lockio.bin");
    return rfails != before;
}

/* NtLockFile/NtUnlockFile (bug: not exported) */
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } NT_IOSB;
typedef LONG (WINAPI *nt_lock_fn)(HANDLE, HANDLE, void *, void *, NT_IOSB *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef LONG (WINAPI *nt_unlock_fn)(HANDLE, NT_IOSB *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG);
static void *nt_apc_ctx; static NT_IOSB *nt_apc_io; static int nt_apc_calls;
static VOID WINAPI nt_lock_apc(void *ctx, NT_IOSB *io, ULONG r) { (void)r; nt_apc_ctx = ctx; nt_apc_io = io; nt_apc_calls++; }
static struct { nt_lock_fn lock; HANDLE h; NT_IOSB io; LARGE_INTEGER off, len; LONG ret; } nt_pend;
static DWORD WINAPI nt_pend_thread(void *p)
{
    (void)p;
    nt_pend.ret = nt_pend.lock(nt_pend.h, NULL, nt_lock_apc, (void *)0x88, &nt_pend.io, &nt_pend.off, &nt_pend.len, 0, FALSE, TRUE);
    return 0;   /* exits before the grant */
}
static int test_nt_lock_file(void)
{
    int before = rfails;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_lock_fn lock = (nt_lock_fn)GetProcAddress(ntdll, "NtLockFile");
    nt_unlock_fn unlock = (nt_unlock_fn)GetProcAddress(ntdll, "NtUnlockFile");
    RCHECK(lock && unlock && GetProcAddress(ntdll, "ZwLockFile") && GetProcAddress(ntdll, "ZwUnlockFile"));
    if (!lock || !unlock) return 1;
    HANDLE a = CreateFileA("ntlock.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE b = CreateFileA("ntlock.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    char buf[64] = { 0 }; DWORD n;
    RCHECK(WriteFile(a, buf, sizeof buf, &n, NULL));
    NT_IOSB io; LARGE_INTEGER off, len;
    off.QuadPart = 10; len.QuadPart = 10;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* success: the IO_STATUS_BLOCK and the event */
    io.Status = 0x1234; io.Information = 77;
    RCHECK(lock(a, ev, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == 0 && io.Status == 0 && io.Information == 0);
    RCHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    /* a conflict: STATUS_LOCK_NOT_GRANTED, the event reset, the IO_STATUS_BLOCK untouched, no last error */
    io.Status = 0x1234; io.Information = 77;
    SetLastError(0xbeef);
    RCHECK(lock(b, ev, NULL, NULL, &io, &off, &len, 0, TRUE, FALSE) == (LONG)0xC0000055 && io.Status == 0x1234 && io.Information == 77);
    RCHECK(GetLastError() == 0xbeef && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
    SetLastError(0);
    RCHECK(!LockFile(b, 15, 0, 1, 0) && GetLastError() == ERROR_LOCK_VIOLATION);       /* the same locks as LockFile */
    /* unlock: exactly the range, STATUS_RANGE_NOT_LOCKED otherwise (Win11 writes {STATUS_RANGE_NOT_LOCKED, 0} to iosb) */
    len.QuadPart = 5;
    io.Status = 0x1234; io.Information = 77;
    RCHECK(unlock(a, &io, &off, &len, 0) == (LONG)0xC000007E && io.Status == (LONG)0xC000007E && io.Information == 0);
    RCHECK(unlock(b, &io, &off, &len, 0) == (LONG)0xC000007E);
    len.QuadPart = 10; io.Information = 77;
    RCHECK(unlock(b, &io, &off, &len, 0) == (LONG)0xC000007E);                           /* another handle's */
    RCHECK(unlock(a, &io, &off, &len, 0) == 0 && io.Status == 0 && io.Information == 0);
    RCHECK(unlock(a, &io, &off, &len, 0) == (LONG)0xC000007E);                           /* twice */
    /* a key: unlock needs it, and only transfers with that key may enter the range (FsRtl's rule) */
    off.QuadPart = 30;
    RCHECK(lock(a, NULL, NULL, NULL, &io, &off, &len, 7, TRUE, TRUE) == 0);
    SetLastError(0);
    RCHECK(!rd(a, 30, 5, &n) && GetLastError() == ERROR_LOCK_VIOLATION);                 /* ReadFile: key 0 */
    typedef LONG (WINAPI *nt_io_fn)(HANDLE, HANDLE, void *, void *, NT_IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    nt_io_fn nt_read = (nt_io_fn)GetProcAddress(ntdll, "NtReadFile");
    ULONG k7 = 7, k8 = 8;
    RCHECK(nt_read(a, NULL, NULL, NULL, &io, buf, 5, &off, &k7) == 0 && io.Information == 5);
    RCHECK(nt_read(a, NULL, NULL, NULL, &io, buf, 5, &off, &k8) == (LONG)0xC0000054);
    RCHECK(nt_read(b, NULL, NULL, NULL, &io, buf, 5, &off, &k7) == (LONG)0xC0000054);   /* another handle */
    RCHECK(lock(a, NULL, NULL, NULL, &io, &off, &len, 8, TRUE, FALSE) == (LONG)0xC0000055);   /* shared over another key's */
    RCHECK(lock(a, NULL, NULL, NULL, &io, &off, &len, 7, TRUE, FALSE) == 0);              /* shared over its own */
    RCHECK(unlock(a, &io, &off, &len, 0) == (LONG)0xC000007E);
    RCHECK(unlock(a, &io, &off, &len, 7) == 0 && unlock(a, &io, &off, &len, 7) == 0 && unlock(a, &io, &off, &len, 7) == (LONG)0xC000007E);
    RCHECK(rd(a, 30, 5, &n));
    /* misuse */
    RCHECK(lock((HANDLE)(ULONG_PTR)0xdead0, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC0000008);
    RCHECK(lock(ev, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC0000024);   /* not a file */
    RCHECK(unlock(ev, &io, &off, &len, 0) == (LONG)0xC0000024);
    RCHECK(lock(a, NULL, NULL, NULL, NULL, &off, &len, 0, TRUE, TRUE) == (LONG)0xC0000005);
    RCHECK(lock(a, NULL, NULL, NULL, &io, NULL, &len, 0, TRUE, TRUE) == (LONG)0xC0000005);
    RCHECK(unlock(a, NULL, &off, &len, 0) == (LONG)0xC0000005);
    RCHECK(lock(a, a, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC0000024);    /* the event is a file */
    off.QuadPart = 0x7FFFFFFFFFFFFFFFll; len.QuadPart = 0x7FFFFFFFFFFFFFFFll;
    RCHECK(lock(a, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == 0 && unlock(a, &io, &off, &len, 0) == 0);   /* ends below 2^64 */
    off.QuadPart = -1; len.QuadPart = 2;
    RCHECK(lock(a, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC00001A1);   /* wraps around (STATUS_INVALID_LOCK_RANGE) */
    HANDLE attr = CreateFileA("ntlock.bin", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    off.QuadPart = 50; len.QuadPart = 1;
    RCHECK(attr != INVALID_HANDLE_VALUE && lock(attr, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC0000022);
    SetLastError(0);
    RCHECK(!LockFile(attr, 50, 0, 1, 0) && GetLastError() == ERROR_ACCESS_DENIED);       /* no data access */
    SetLastError(0);
    RCHECK(!UnlockFile(attr, 50, 0, 1, 0) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(attr);
    /* an APC on success, with its context and the IO_STATUS_BLOCK */
    nt_apc_calls = 0;
    RCHECK(lock(a, NULL, nt_lock_apc, (void *)0x55, &io, &off, &len, 0, TRUE, TRUE) == 0);
    RCHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && nt_apc_calls == 1 && nt_apc_ctx == (void *)0x55 && nt_apc_io == &io);
    RCHECK(unlock(a, &io, &off, &len, 0) == 0);
    /* an overlapped handle that must wait: STATUS_PENDING, completes through the event when the range is free */
    HANDLE c = CreateFileA("ntlock.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    off.QuadPart = 40; len.QuadPart = 4;
    RCHECK(LockFile(a, 40, 0, 4, 0));
    io.Status = 0x1234;
    SetEvent(ev);
    RCHECK(lock(c, ev, NULL, NULL, &io, &off, &len, 0, FALSE, TRUE) == 0x103);
    RCHECK(WaitForSingleObject(ev, 100) == WAIT_TIMEOUT && io.Status == 0x1234);
    RCHECK(UnlockFile(a, 40, 0, 4, 0));
    RCHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && io.Status == 0 && io.Information == 0);
    SetLastError(0);
    RCHECK(!LockFile(a, 41, 0, 1, 0) && GetLastError() == ERROR_LOCK_VIOLATION);        /* c holds it now */
    /* a pending one through a completion port (the APC context is the packet's OVERLAPPED), then cancelled */
    HANDLE port = CreateIoCompletionPort(c, NULL, 9, 0);
    RCHECK(unlock(c, &io, &off, &len, 0) == 0 && LockFile(a, 40, 0, 4, 0));
    RCHECK(lock(c, NULL, NULL, (void *)0x66, &io, &off, &len, 0, FALSE, TRUE) == 0x103);
    RCHECK(UnlockFile(a, 40, 0, 4, 0));
    DWORD pn; ULONG_PTR key; OVERLAPPED *po;
    RCHECK(GetQueuedCompletionStatus(port, &pn, &key, &po, 5000) && key == 9 && po == (OVERLAPPED *)0x66 && io.Status == 0);
    RCHECK(unlock(c, &io, &off, &len, 0) == 0 && LockFile(a, 40, 0, 4, 0));
    NT_IOSB io2; io2.Status = 0x1234;
    RCHECK(lock(c, NULL, NULL, (void *)0x77, &io2, &off, &len, 0, FALSE, TRUE) == 0x103);
    RCHECK(CancelIoEx(c, (OVERLAPPED *)&io2));
    RCHECK(GetQueuedCompletionStatus(port, &pn, &key, &po, 5000) == FALSE && po == (OVERLAPPED *)0x77 && io2.Status == (LONG)0xC0000120);
    RCHECK(UnlockFile(a, 40, 0, 4, 0));
    /* an APC on a handle bound to a completion port: STATUS_INVALID_PARAMETER, as Windows (bug: the APC won) */
    io.Status = 0x1234;
    RCHECK(lock(c, NULL, nt_lock_apc, NULL, &io, &off, &len, 0, TRUE, TRUE) == (LONG)0xC000000D && io.Status == 0x1234);
    /* a pending request whose issuing thread exits before the grant: IoCancelThreadIo cancels it with
     * STATUS_CANCELLED without delivering the APC to the exited thread (no crash, lock not granted) */
    HANDLE d = CreateFileA("ntlock.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    RCHECK(LockFile(a, 40, 0, 4, 0));
    nt_pend.lock = lock; nt_pend.h = d; nt_pend.io.Status = 0x1234; nt_pend.off = off; nt_pend.len = len; nt_apc_calls = 0;
    HANDLE t = CreateThread(NULL, 0, nt_pend_thread, NULL, 0, NULL);
    RCHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && nt_pend.ret == 0x103);
    CloseHandle(t);
    RCHECK(UnlockFile(a, 40, 0, 4, 0));
    for (int i = 0; i < 500 && nt_pend.io.Status == 0x1234; i++) Sleep(10);
    RCHECK(nt_pend.io.Status == (LONG)0xC0000120 && SleepEx(0, TRUE) == 0 && nt_apc_calls == 0);
    /* Lock was cancelled on thread exit, so a can re-acquire it immediately */
    RCHECK(LockFile(a, 40, 0, 4, 0) && UnlockFile(a, 40, 0, 4, 0));
    CloseHandle(d);
    CloseHandle(port); CloseHandle(c); CloseHandle(ev);
    CloseHandle(a); CloseHandle(b);
    DeleteFileA("ntlock.bin");
    return rfails != before;
}

/* transfers against another process's locks, and a process that dies holding locks (bug: not enforced) */
static int test_lock_io_cross_process(void)
{
    int before = rfails;
    char full[MAX_PATH], args[MAX_PATH + 96], buf[1000] = { 0 };
    DWORD n;
    HANDLE w = CreateFileA("xlockio.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(w != INVALID_HANDLE_VALUE && WriteFile(w, buf, sizeof buf, &n, NULL));
    GetFullPathNameA("xlockio.bin", MAX_PATH, full, NULL);
#define IOTRY(write, off, len) (snprintf(args, sizeof args, "io-try \"%s\" %d %u %u", full, write, (unsigned)(off), (unsigned)(len)), run_child(args))
    RCHECK(IOTRY(0, 100, 10) == 0 && IOTRY(1, 100, 10) == 0);                 /* nothing held */
    RCHECK(LockFile(w, 100, 0, 10, 0));
    RCHECK(IOTRY(0, 105, 1) == ERROR_LOCK_VIOLATION && IOTRY(1, 95, 10) == ERROR_LOCK_VIOLATION);
    RCHECK(IOTRY(0, 110, 5) == 0 && IOTRY(1, 90, 10) == 0);                   /* beside it */
    RCHECK(UnlockFile(w, 100, 0, 10, 0) && IOTRY(1, 105, 1) == 0);
    OVERLAPPED o = { 0 };
    o.Offset = 200;
    RCHECK(LockFileEx(w, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));            /* shared: reads only */
    RCHECK(IOTRY(0, 200, 10) == 0 && IOTRY(1, 205, 1) == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(w, 0, 10, 0, &o) && IOTRY(1, 205, 1) == 0);
    HANDLE r = CreateFileA("xlockio.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(LockFile(r, 300, 0, 10, 0));                                      /* exclusive on a read-only handle */
    RCHECK(IOTRY(0, 300, 1) == ERROR_LOCK_VIOLATION && IOTRY(1, 309, 1) == ERROR_LOCK_VIOLATION);
    CloseHandle(r);
    RCHECK(IOTRY(0, 300, 10) == 0);                                            /* closed: gone */
    /* the other process holds the lock, then dies */
    char self[MAX_PATH], cmd[2 * MAX_PATH + 64]; GetModuleFileNameA(NULL, self, MAX_PATH);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "titania_lock_hold");
    snprintf(cmd, sizeof cmd, "\"%s\" lock-hold \"%s\" titania_lock_hold", self, full);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    RCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    RCHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    SetLastError(0);
    RCHECK(!rd(w, 505, 10, &n) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0);
    SetLastError(0);
    RCHECK(!wr(w, 500, 1, &n) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(rd(w, 510, 10, &n) && n == 10 && wr(w, 490, 10, &n));
    RCHECK(SetFilePointer(w, 506, NULL, FILE_BEGIN) == 506);
    SetLastError(0);
    RCHECK(!ReadFile(w, buf, 1, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION && SetFilePointer(w, 0, NULL, FILE_CURRENT) == 506);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(ev);
    RCHECK(rd(w, 505, 10, &n) && n == 10 && wr(w, 500, 10, &n) && n == 10);
#undef IOTRY
    CloseHandle(w);
    DeleteFileA("xlockio.bin");
    return rfails != before;
}


/* OpenFile and the LZ calls (bug: not implemented; LZClose closed plain handles only). The packed sample is
 * "This is a test file." through COMPRESS.EXE (Windows Server 2003 Resource Kit), as in Wine's lz32 tests, with
 * the expanded length in the header set to 20 (the sample has 0x1475 there; reads end with the data either way). */
static const unsigned char lz_sample[] = {
    0x53, 0x5A, 0x44, 0x44, 0x88, 0xF0, 0x27, 0x33, 0x41, 0x74, 0x14, 0x00, 0x00, 0x00, 0xDF, 0x54, 0x68, 0x69,
    0x73, 0x20, 0xF2, 0xF0, 0x61, 0x20, 0xFF, 0x74, 0x65, 0x73, 0x74, 0x20, 0x66, 0x69, 0x6C, 0x03, 0x65, 0x2E };
static void lz_write(const char *name, const void *p, DWORD n)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(h, p, n, &w, NULL); CloseHandle(h);
}
static int test_lz(void)
{
    int before = rfails;
    char buf[64], full[MAX_PATH], exp[MAX_PATH];
    OFSTRUCT ofs;
    const char *text = "This is a test file.";
    lz_write("lzfile.tx_", lz_sample, sizeof lz_sample);
    GetFullPathNameA("lzfile.tx_", MAX_PATH, full, NULL);
    RCHECK(LZStart() == 1);
    /* LZOpenFileA on the packed file: an LZ handle */
    memset(&ofs, 0xA5, sizeof ofs);
    INT h = LZOpenFileA("lzfile.tx_", &ofs, OF_READ);
    RCHECK((h & 3) && ofs.cBytes == sizeof ofs && ofs.nErrCode == 0 && !lstrcmpiA(ofs.szPathName, full));
    RCHECK(LZRead(h, buf, 20) == 20 && !memcmp(buf, text, 20));
    RCHECK(LZRead(h, buf, 20) == 0);                                            /* at the end: nothing (Win11) */
    RCHECK(LZRead(h, buf, 0) == 0);
    RCHECK(LZSeek(h, 5, 0) == 5 && LZRead(h, buf, 4) == 4 && !memcmp(buf, "is a", 4));   /* backwards: restarts */
    RCHECK(LZSeek(h, -3, 2) == 17 && LZRead(h, buf, 10) == 3 && !memcmp(buf, "le.", 3));  /* from the end */
    RCHECK(LZSeek(h, 0, 1) == 20 && LZSeek(h, -10, 1) == 10 && LZRead(h, buf, 4) == 4 && !memcmp(buf, "test", 4));
    RCHECK(LZSeek(h, -1, 0) == LZERROR_BADVALUE && LZSeek(h, 0, 3) == LZERROR_BADVALUE);
    RCHECK(LZSeek(h, 0, 1) == 14);                                              /* a failed seek moves nothing */
    RCHECK(LZSeek(h, 21, 0) == 21 && LZRead(h, buf, 4) == 0 && LZSeek(h, 14, 0) == 14);   /* past the end (Win11) */
    RCHECK(LZRead(h, buf, -1) == LZERROR_BADVALUE);
    LZClose(h);
    /* a header length beyond the data (the original sample): reads end with the data */
    unsigned char longer[sizeof lz_sample]; memcpy(longer, lz_sample, sizeof longer); longer[10] = 0x75; longer[11] = 0x14;
    lz_write("lzlong.tx_", longer, sizeof longer);
    h = LZOpenFileA("lzlong.tx_", &ofs, OF_READ);
    RCHECK((h & 3) && LZRead(h, buf, 64) == 20 && !memcmp(buf, text, 20) && LZRead(h, buf, 64) == LZERROR_READ);
    LZClose(h);
    DeleteFileA("lzlong.tx_");
    /* the expanded name finds the packed file ("._" / '_' mangling) */
    memset(&ofs, 0xA5, sizeof ofs);
    h = LZOpenFileA("lzfile.txt", &ofs, OF_READ);
    RCHECK((h & 3) && ofs.nErrCode == 0 && !lstrcmpiA(ofs.szPathName, full));
    RCHECK(LZRead(h, buf, 64) == 20 && !memcmp(buf, text, 20));
    LZClose(h);
    memset(&ofs, 0xA5, sizeof ofs);
    SetLastError(0);
    RCHECK(LZOpenFileA("lzmissing.txt", &ofs, OF_READ) == LZERROR_BADINHANDLE && GetLastError() == ERROR_FILE_NOT_FOUND);
    RCHECK(ofs.cBytes == 0xA5 && ofs.nErrCode == ERROR_FILE_NOT_FOUND);         /* cBytes stays */
    WCHAR wbuf[MAX_PATH];
    h = LZOpenFileW(L"lzfile.tx_", &ofs, OF_READ);
    RCHECK((h & 3) && LZRead(h, buf, 64) == 20);
    LZClose(h);
    /* GetExpandedName: the stored last character in the name's case */
    RCHECK(GetExpandedNameA((LPSTR)"lzfile.tx_", buf) == 1 && !strcmp(buf, "lzfile.txt"));
    RCHECK(GetExpandedNameA((LPSTR)"LZFILE.TX_", buf) == 1 && !strcmp(buf, "LZFILE.TXT"));
    RCHECK(GetExpandedNameW((LPWSTR)L"lzfile.tx_", wbuf) == 0 && !wcscmp(wbuf, L"lzfile.txt"));
    lz_write("lzplain.tx_", "plain", 5);
    RCHECK(GetExpandedNameA((LPSTR)"lzplain.tx_", buf) == 1 && !strcmp(buf, "lzplain.tx_"));   /* not packed */
    RCHECK(GetExpandedNameA((LPSTR)"lzmissing.tx_", buf) == LZERROR_BADVALUE);
    /* LZCopy: expands into the target, which gets the source's write time */
    FILETIME old = { 0x12345678, 0x01D00000 };
    HANDLE t = CreateFileA("lzfile.tx_", FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(SetFileTime(t, NULL, NULL, &old)); CloseHandle(t);
    INT src = LZOpenFileA("lzfile.tx_", &ofs, OF_READ), dst = LZOpenFileA("lzout.txt", &ofs, OF_CREATE);
    RCHECK((src & 3) && dst > 0 && dst != HFILE_ERROR);
    RCHECK(LZCopy(src, dst) == 20);
    FILETIME got = { 0 };
    RCHECK(GetFileTime((HANDLE)(LONG_PTR)dst, NULL, NULL, &got) && got.dwLowDateTime == old.dwLowDateTime && got.dwHighDateTime == old.dwHighDateTime);
    LZClose(src); LZClose(dst);
    HANDLE r = CreateFileA("lzout.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0;
    RCHECK(ReadFile(r, buf, 64, &n, NULL) && n == 20 && !memcmp(buf, text, 20)); CloseHandle(r);
    /* from a plain handle of a packed file: expanded, and the handle stays the caller's */
    INT ps = OpenFile("lzfile.tx_", &ofs, OF_READ);
    dst = OpenFile("lzout.txt", &ofs, OF_CREATE);
    RCHECK(ps != HFILE_ERROR && !(ps & 3) && CopyLZFile(ps, dst) == 20);
    RCHECK(CloseHandle((HANDLE)(LONG_PTR)ps) && CloseHandle((HANDLE)(LONG_PTR)dst));
    /* a file that is not packed is copied as it is */
    src = LZOpenFileA("lzplain.tx_", &ofs, OF_READ); dst = LZOpenFileA("lzout.txt", &ofs, OF_CREATE);
    RCHECK(src > 0 && !(src & 3) && LZCopy(src, dst) == 5);
    LZClose(src); LZClose(dst);
    RCHECK(LZCopy(src, LZOpenFileA("lzout.txt", &ofs, OF_CREATE)) < 0);           /* closed source */
    /* LZInit: unpacked handles come back rewound; bad handles, unknown methods and the 16 slots */
    ps = OpenFile("lzplain.tx_", &ofs, OF_READ);
    RCHECK(LZInit(ps) == ps && SetFilePointer((HANDLE)(LONG_PTR)ps, 0, NULL, FILE_CURRENT) == 0);
    _lclose(ps);
    RCHECK(LZInit(0xdead0) == LZERROR_BADINHANDLE);
    unsigned char bad[sizeof lz_sample]; memcpy(bad, lz_sample, sizeof bad); bad[8] = 'B';
    lz_write("lzbad.tx_", bad, sizeof bad);
    ps = OpenFile("lzbad.tx_", &ofs, OF_READ);
    RCHECK(LZInit(ps) == LZERROR_UNKNOWNALG);
    _lclose(ps);
    INT many[17]; int opened = 0;
    for (int i = 0; i < 17; i++) { many[i] = LZOpenFileA("lzfile.tx_", &ofs, OF_READ); if (many[i] > 0 && (many[i] & 3)) opened++; }
    RCHECK(opened == 16 && many[16] > 0 && !(many[16] & 3));                    /* no slot left: the plain handle */
    ps = OpenFile("lzfile.tx_", &ofs, OF_READ);
    RCHECK(LZInit(ps) == LZERROR_GLOBALLOC);
    _lclose(ps);
    for (int i = 0; i < 17; i++) LZClose(many[i]);
    RCHECK(GetProcAddress(LoadLibraryA("lz32.dll"), "LZOpenFileA") != NULL);
    /* LZ handles are never real handle values (multiples of 4) (bug: 0x400 + slot could be a real handle) */
    h = LZOpenFileA("lzfile.tx_", &ofs, OF_READ);
    RCHECK(h > 0 && (h & 3) != 0);
    LZClose(h);
    /* the extension follows the last dot (bug: the first) */
    unsigned char two[sizeof lz_sample]; memcpy(two, lz_sample, sizeof two);
    lz_write("lz.two.t_", two, sizeof two);
    h = LZOpenFileA("lz.two.t", &ofs, OF_READ);
    RCHECK(h > 0 && (h & 3) != 0 && LZRead(h, buf, 64) == 20);
    LZClose(h);
    RCHECK(GetExpandedNameA((LPSTR)"lz.two.t_", buf) == 1 && !strcmp(buf, "lz.two.tt"));
    two[9] = 0;                                                                  /* no stored character */
    lz_write("lz.b._", two, sizeof two);
    RCHECK(GetExpandedNameA((LPSTR)"lz.b._", buf) == 1 && !strcmp(buf, "lz.b"));
    DeleteFileA("lz.two.t_"); DeleteFileA("lz.b._");
    /* OpenFile */
    memset(&ofs, 0xA5, sizeof ofs);
    GetFullPathNameA("lznew.bin", MAX_PATH, exp, NULL);
    RCHECK(OpenFile("lznew.bin", &ofs, OF_PARSE) == 0 && ofs.cBytes == sizeof ofs && !lstrcmpiA(ofs.szPathName, exp) && ofs.fFixedDisk);
    RCHECK(GetFileAttributesA("lznew.bin") == INVALID_FILE_ATTRIBUTES);           /* only parsed */
    memset(&ofs, 0xA5, sizeof ofs);
    SetLastError(0);
    RCHECK(OpenFile("lznew.bin", &ofs, OF_EXIST) == HFILE_ERROR && GetLastError() == ERROR_FILE_NOT_FOUND && ofs.nErrCode == ERROR_FILE_NOT_FOUND);
    INT f = OpenFile("lznew.bin", &ofs, OF_CREATE | OF_READWRITE);
    RCHECK(f != HFILE_ERROR && ofs.nErrCode == 0 && _lwrite(f, "abc", 3) == 3);
    _lclose(f);
    RCHECK(OpenFile("lznew.bin", &ofs, OF_EXIST) == 1);
    f = OpenFile("lznew.bin", &ofs, OF_READ);
    RCHECK(f != HFILE_ERROR && _lread(f, buf, 10) == 3);
    SetLastError(0);
    RCHECK(_lwrite(f, "x", 1) == (UINT)HFILE_ERROR);                              /* read-only */
    _lclose(f);
    OFSTRUCT keep = ofs;                                                         /* OF_REOPEN | OF_VERIFY: unchanged */
    f = OpenFile(NULL, &keep, OF_REOPEN | OF_VERIFY | OF_READ);
    RCHECK(f != HFILE_ERROR); _lclose(f);
    t = CreateFileA("lznew.bin", FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(SetFileTime(t, NULL, NULL, &old)); CloseHandle(t);
    keep = ofs;
    RCHECK(OpenFile(NULL, &keep, OF_REOPEN | OF_VERIFY | OF_READ) == HFILE_ERROR);     /* changed since */
    f = OpenFile("lznew.bin", &ofs, OF_SHARE_EXCLUSIVE | OF_READ);
    SetLastError(0);
    RCHECK(f != HFILE_ERROR && OpenFile("lznew.bin", &keep, OF_READ) == HFILE_ERROR && GetLastError() == ERROR_SHARING_VIOLATION && keep.nErrCode == ERROR_SHARING_VIOLATION);
    _lclose(f);
    RCHECK(OpenFile("lznew.bin", &ofs, OF_DELETE) == 1 && GetFileAttributesA("lznew.bin") == INVALID_FILE_ATTRIBUTES);
    SetLastError(0);
    RCHECK(OpenFile("lznew.bin", &ofs, OF_DELETE) == HFILE_ERROR && GetLastError() == ERROR_FILE_NOT_FOUND);
    char longname[200]; memset(longname, 'a', 150); longname[150] = 0;
    RCHECK(OpenFile(longname, &ofs, OF_PARSE) == HFILE_ERROR);                    /* beyond OFS_MAXPATHNAME */
    DeleteFileA("lzfile.tx_"); DeleteFileA("lzplain.tx_"); DeleteFileA("lzout.txt"); DeleteFileA("lzbad.tx_");
    return rfails != before;
}


/* OpenFileById (bug: missing) by the ids GetFileInformationByHandle(Ex) report; FindFirst/NextFileNameW (bug:
 * ERROR_NOT_SUPPORTED): the hard links of a file without the drive */
static HANDLE open_by_id(HANDLE hint, FILE_ID_TYPE type, const void *id, size_t n, DWORD acc, DWORD share, DWORD flags)
{
    FILE_ID_DESCRIPTOR d; memset(&d, 0, sizeof d);
    d.dwSize = sizeof d; d.Type = type; memcpy(&d.FileId, id, n);
    return OpenFileById(hint, &d, acc, share, NULL, flags);
}
static int test_file_ids(void)
{
    int before = rfails;
    DWORD n;
    char b[8] = { 0 };
    CreateDirectoryW(L"fid_d", NULL);
    HANDLE h = CreateFileW(L"fid_a.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "fid", 3, &n, NULL));
    BY_HANDLE_FILE_INFORMATION bi; FILE_ID_INFO fi;
    RCHECK(GetFileInformationByHandle(h, &bi) && GetFileInformationByHandleEx(h, FileIdInfo, &fi, sizeof fi));
    LONGLONG id = (LONGLONG)bi.nFileIndexHigh << 32 | bi.nFileIndexLow;
    HANDLE dir = CreateFileW(L".", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    RCHECK(dir != INVALID_HANDLE_VALUE);
    /* by the 64-bit id and by the 128-bit one; the hint is any handle on the volume (a file too) */
    HANDLE f = open_by_id(dir, FileIdType, &id, 8, GENERIC_READ, 7, 0);
    RCHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, 8, &n, NULL) && n == 3 && !memcmp(b, "fid", 3));
    BY_HANDLE_FILE_INFORMATION bi2;
    RCHECK(GetFileInformationByHandle(f, &bi2) && bi2.nFileIndexLow == bi.nFileIndexLow && bi2.nFileIndexHigh == bi.nFileIndexHigh);
    SetLastError(0);
    RCHECK(!WriteFile(f, "x", 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);            /* the access asked for */
    CloseHandle(f);
    f = open_by_id(h, ExtendedFileIdType, &fi.FileId, sizeof fi.FileId, GENERIC_READ, 7, 0);
    RCHECK(f != INVALID_HANDLE_VALUE);
    CloseHandle(f);
    /* another directory than the hint's: the drive is searched */
    HANDLE g = CreateFileW(L"fid_d\\fid_b.bin", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(g != INVALID_HANDLE_VALUE && GetFileInformationByHandle(g, &bi2));
    LONGLONG id2 = (LONGLONG)bi2.nFileIndexHigh << 32 | bi2.nFileIndexLow;
    CloseHandle(g);
    HANDLE sub = CreateFileW(L"fid_d", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    f = open_by_id(sub, FileIdType, &id, 8, GENERIC_READ, 7, 0);   /* fid_a.bin is above the hint */
    RCHECK(f != INVALID_HANDLE_VALUE);
    CloseHandle(f);
    f = open_by_id(h, FileIdType, &id2, 8, GENERIC_READ, 7, 0);
    RCHECK(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &bi2) && ((LONGLONG)bi2.nFileIndexHigh << 32 | bi2.nFileIndexLow) == id2);
    CloseHandle(f);
    /* a directory: Win11 OpenFileById opens directories even without FILE_FLAG_BACKUP_SEMANTICS */
    RCHECK(GetFileInformationByHandle(sub, &bi2));
    LONGLONG did = (LONGLONG)bi2.nFileIndexHigh << 32 | bi2.nFileIndexLow;
    f = open_by_id(dir, FileIdType, &did, 8, GENERIC_READ, 7, 0);
    RCHECK(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &bi2) && (bi2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    f = open_by_id(dir, FileIdType, &did, 8, GENERIC_READ, 7, FILE_FLAG_BACKUP_SEMANTICS);
    RCHECK(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &bi2) && (bi2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    CloseHandle(f);
    /* FILE_FLAG_OVERLAPPED counts for a folder and a link too: a completion port takes the handle (bug: ERROR_INVALID_PARAMETER) */
    LONGLONG lid = 0;
    RCHECK(CreateSymbolicLinkW(L"fid_lnk", L"fid_a.bin", 2 /* ALLOW_UNPRIVILEGED_CREATE */));
    HANDLE l = CreateFileW(L"fid_lnk", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RCHECK(l != INVALID_HANDLE_VALUE && GetFileInformationByHandle(l, &bi2) && (bi2.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT));
    lid = (LONGLONG)bi2.nFileIndexHigh << 32 | bi2.nFileIndexLow;
    CloseHandle(l);
    for (int i = 0; i < 4; i++) {
        f = open_by_id(dir, FileIdType, i & 1 ? &lid : &did, 8, GENERIC_READ, 7, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | (i & 2 ? FILE_FLAG_OVERLAPPED : 0));
        RCHECK(f != INVALID_HANDLE_VALUE);
        SetLastError(0);
        HANDLE cp = CreateIoCompletionPort(f, NULL, 1, 0);
        RCHECK(i & 2 ? cp != NULL : !cp && GetLastError() == ERROR_INVALID_PARAMETER);
        if (cp) CloseHandle(cp);
        CloseHandle(f);
    }
    RCHECK(DeleteFileW(L"fid_lnk"));
    /* the share modes of the other opens apply */
    HANDLE x = CreateFileW(L"fid_d\\fid_b.bin", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    RCHECK(x != INVALID_HANDLE_VALUE && open_by_id(dir, FileIdType, &id2, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(x);
    /* failures + unaligned/bad caller buffers */
    SetLastError(0);
    RCHECK(OpenFileById(dir, NULL, GENERIC_READ, 7, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        FILE_ID_DESCRIPTOR bad_sz; memset(&bad_sz, 0, sizeof bad_sz); bad_sz.dwSize = 16; bad_sz.Type = FileIdType; memcpy(&bad_sz.FileId, &id, 8);
        SetLastError(0);
        RCHECK(OpenFileById(dir, &bad_sz, GENERIC_READ, 7, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
        LONGLONG zero = 0;
        SetLastError(0);
        RCHECK(open_by_id(dir, FileIdType, &zero, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE ubuf[sizeof(FILE_ID_DESCRIPTOR) + 3];
        FILE_ID_DESCRIPTOR good_d; memset(&good_d, 0, sizeof good_d); good_d.dwSize = sizeof good_d; good_d.Type = FileIdType; memcpy(&good_d.FileId, &id, 8);
        memcpy(ubuf + 1, &good_d, sizeof good_d);
        HANDLE uf = OpenFileById(dir, (LPFILE_ID_DESCRIPTOR)(ubuf + 1), GENERIC_READ, 7, NULL, 0);
        RCHECK(uf != INVALID_HANDLE_VALUE);
        if (uf != INVALID_HANDLE_VALUE) CloseHandle(uf);
        SetLastError(0);
        RCHECK(OpenFileById(dir, (LPFILE_ID_DESCRIPTOR)(ULONG_PTR)0x1000, GENERIC_READ, 7, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS);
    }
    SetLastError(0);
    RCHECK(open_by_id(dir, (FILE_ID_TYPE)3, &id, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    RCHECK(open_by_id((HANDLE)(ULONG_PTR)0xdead0, FileIdType, &id, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SetLastError(0);
    RCHECK(open_by_id(ev, FileIdType, &id, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    BYTE oid[16] = { 1 };
    SetLastError(0);
    RCHECK(open_by_id(dir, ObjectIdType, oid, 16, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    FILE_ID_128 big = fi.FileId; big.Identifier[15] = 1;
    SetLastError(0);
    RCHECK(open_by_id(dir, ExtendedFileIdType, &big, sizeof big, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    /* hard links: every name of the file on its drive, without the drive */
    WCHAR full[MAX_PATH], full2[MAX_PATH], name[MAX_PATH];
    GetFullPathNameW(L"fid_a.bin", MAX_PATH, full, NULL);
    GetFullPathNameW(L"fid_d\\fid_link.bin", MAX_PATH, full2, NULL);
    n = MAX_PATH;
    HANDLE fn = FindFirstFileNameW(L"fid_a.bin", 0, &n, name);
    RCHECK(fn != INVALID_HANDLE_VALUE && !lstrcmpiW(name, full + 2) && n == wcslen(full + 2) + 1);
    n = MAX_PATH;
    SetLastError(0);
    RCHECK(!FindNextFileNameW(fn, &n, name) && GetLastError() == ERROR_HANDLE_EOF);
    FindClose(fn);
    RCHECK(CreateHardLinkW(L"fid_d\\fid_link.bin", L"fid_a.bin", NULL));
    n = 0;
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_a.bin", 0, &n, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_MORE_DATA &&
           (n == wcslen(full + 2) + 1 || n == wcslen(full2 + 2) + 1));
    n = 1;
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_a.bin", 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_MORE_DATA &&
           (n == wcslen(full + 2) + 1 || n == wcslen(full2 + 2) + 1));
    {
        /* unaligned len + name buffers; bad pointers */
        BYTE ulen[8]; DWORD init_n = MAX_PATH; memcpy(ulen + 1, &init_n, 4);
        BYTE uname[MAX_PATH * sizeof(WCHAR) + 3];
        HANDLE ufn = FindFirstFileNameW(L"fid_a.bin", 0, (DWORD *)(ulen + 1), (WCHAR *)(uname + 1));
        DWORD got_n = 0; memcpy(&got_n, ulen + 1, 4);
        RCHECK(ufn != INVALID_HANDLE_VALUE && got_n > 1);
        if (ufn != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            RCHECK(!FindNextFileNameW(ufn, (DWORD *)(ULONG_PTR)0x1000, name) && GetLastError() == ERROR_NOACCESS);
            n = MAX_PATH; SetLastError(0);
            RCHECK(!FindNextFileNameW(ufn, &n, (WCHAR *)(ULONG_PTR)0x1000) && GetLastError() == ERROR_NOACCESS);
            /* failed write did not consume the second link */
            RCHECK(FindNextFileNameW(ufn, &n, name));
            FindClose(ufn);
        }
        SetLastError(0);
        RCHECK(FindFirstFileNameW(L"", 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
        SetLastError(0);
        RCHECK(FindFirstFileNameW((LPCWSTR)(ULONG_PTR)0x1000, 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        RCHECK(FindFirstFileNameW(L"fid_a.bin", 0, (DWORD *)(ULONG_PTR)0x1000, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS);
    }
    n = MAX_PATH;
    fn = FindFirstFileNameW(L"fid_d\\fid_link.bin", 0, &n, name);
    RCHECK(fn != INVALID_HANDLE_VALUE);
    int seen = !lstrcmpiW(name, full + 2) ? 1 : !lstrcmpiW(name, full2 + 2) ? 2 : 0;
    n = 1;
    SetLastError(0);
    RCHECK(!FindNextFileNameW(fn, &n, name) && GetLastError() == ERROR_MORE_DATA && n > 1);   /* kept for the next call */
    RCHECK(FindNextFileNameW(fn, &n, name));
    seen |= !lstrcmpiW(name, full + 2) ? 1 : !lstrcmpiW(name, full2 + 2) ? 2 : 0;
    RCHECK(seen == 3);
    n = MAX_PATH;
    SetLastError(0);
    RCHECK(!FindNextFileNameW(fn, &n, name) && GetLastError() == ERROR_HANDLE_EOF);
    SetLastError(0);
    RCHECK(!FindNextFileNameW(fn, NULL, name) && GetLastError() == ERROR_INVALID_PARAMETER);
    FindClose(fn);
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_a.bin", 1, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_a.bin", 0, NULL, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_none.bin", 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    RCHECK(FindFirstFileNameW(L"fid_none\\x.bin", 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0);
    RCHECK(!FindNextFileNameW((HANDLE)(ULONG_PTR)0xdead0, &n, name) && GetLastError() == ERROR_INVALID_HANDLE);
    /* a deleted file's id names no file */
    CloseHandle(h);
    RCHECK(DeleteFileW(L"fid_a.bin") && DeleteFileW(L"fid_d\\fid_link.bin"));
    SetLastError(0);
    RCHECK(open_by_id(dir, FileIdType, &id, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    RCHECK(GetProcAddress(GetModuleHandleA("kernelbase.dll"), "OpenFileById") != NULL);
    CloseHandle(sub); CloseHandle(dir);
    DeleteFileW(L"fid_d\\fid_b.bin"); RemoveDirectoryW(L"fid_d");

    /* H1: secondary/tmpfs mount on Z:\tmp (different st_dev from CWD and "/") */
    {
        WCHAR tdir[MAX_PATH], tsub[MAX_PATH], ta[MAX_PATH], tb[MAX_PATH], tlnk[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        swprintf(tdir, MAX_PATH, L"Z:\\tmp\\tt_fid_%lu", (unsigned long)pid);
        swprintf(tsub, MAX_PATH, L"%ls\\sub", tdir);
        swprintf(ta, MAX_PATH, L"%ls\\a.bin", tdir);
        swprintf(tb, MAX_PATH, L"%ls\\b.bin", tsub);
        swprintf(tlnk, MAX_PATH, L"%ls\\lnk.bin", tsub);
        if (CreateDirectoryW(tdir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
            CreateDirectoryW(tsub, NULL);
            HANDLE ha = CreateFileW(ta, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            HANDLE hb = CreateFileW(tb, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            RCHECK(ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE && WriteFile(ha, "tmp", 3, &n, NULL));
            BY_HANDLE_FILE_INFORMATION bia, bib;
            RCHECK(GetFileInformationByHandle(ha, &bia) && GetFileInformationByHandle(hb, &bib));
            LONGLONG ida = (LONGLONG)bia.nFileIndexHigh << 32 | bia.nFileIndexLow;
            HANDLE hsub = CreateFileW(tsub, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            RCHECK(hsub != INVALID_HANDLE_VALUE);
            HANDLE fa = open_by_id(hsub, FileIdType, &ida, 8, GENERIC_READ, 7, 0);
            char tb2[8] = { 0 };
            RCHECK(fa != INVALID_HANDLE_VALUE && ReadFile(fa, tb2, 8, &n, NULL) && n == 3 && !memcmp(tb2, "tmp", 3));
            if (fa != INVALID_HANDLE_VALUE) CloseHandle(fa);
            RCHECK(CreateHardLinkW(tlnk, ta, NULL));
            n = MAX_PATH;
            HANDLE tfn = FindFirstFileNameW(tlnk, 0, &n, name);
            RCHECK(tfn != INVALID_HANDLE_VALUE);
            int tseen = 0;
            if (tfn != INVALID_HANDLE_VALUE) {
                tseen |= !lstrcmpiW(name, ta + 2) ? 1 : !lstrcmpiW(name, tlnk + 2) ? 2 : 0;
                n = MAX_PATH;
                RCHECK(FindNextFileNameW(tfn, &n, name));
                tseen |= !lstrcmpiW(name, ta + 2) ? 1 : !lstrcmpiW(name, tlnk + 2) ? 2 : 0;
                RCHECK(tseen == 3);
                FindClose(tfn);
            }
            CloseHandle(hsub); CloseHandle(hb); CloseHandle(ha);
            DeleteFileW(tlnk); DeleteFileW(tb); DeleteFileW(ta);
            RemoveDirectoryW(tsub); RemoveDirectoryW(tdir);
        }
    }

    /* M3: volume root directory (C:\), volume handle (\\.\C:), \\.\NUL rejection, DELETE_ON_CLOSE */
    {
        WCHAR cdir[MAX_PATH], csub[MAX_PATH], cf[MAX_PATH], cdel[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        swprintf(cdir, MAX_PATH, L"C:\\tt_fid_%lu", (unsigned long)pid);
        swprintf(csub, MAX_PATH, L"%ls\\sub", cdir);
        swprintf(cf, MAX_PATH, L"%ls\\f.bin", csub);
        swprintf(cdel, MAX_PATH, L"%ls\\del.bin", cdir);
        RCHECK(CreateDirectoryW(cdir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
        RCHECK(CreateDirectoryW(csub, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
        HANDLE hc = CreateFileW(cf, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        RCHECK(hc != INVALID_HANDLE_VALUE && WriteFile(hc, "vol", 3, &n, NULL));
        BY_HANDLE_FILE_INFORMATION bic, bir;
        RCHECK(GetFileInformationByHandle(hc, &bic));
        LONGLONG idc = (LONGLONG)bic.nFileIndexHigh << 32 | bic.nFileIndexLow;
        HANDLE hroot = CreateFileW(L"C:\\", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        RCHECK(hroot != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hroot, &bir));
        LONGLONG idroot = (LONGLONG)bir.nFileIndexHigh << 32 | bir.nFileIndexLow;
        CloseHandle(hroot);
        /* open volume root C:\ by ID from a nested file hint: succeeds both with and without BACKUP_SEMANTICS (Win11) */
        HANDLE ro0 = open_by_id(hc, FileIdType, &idroot, 8, GENERIC_READ, 7, 0);
        RCHECK(ro0 != INVALID_HANDLE_VALUE);
        if (ro0 != INVALID_HANDLE_VALUE) CloseHandle(ro0);
        HANDLE ro = open_by_id(hc, FileIdType, &idroot, 8, GENERIC_READ, 7, FILE_FLAG_BACKUP_SEMANTICS);
        BY_HANDLE_FILE_INFORMATION bir2;
        RCHECK(ro != INVALID_HANDLE_VALUE && GetFileInformationByHandle(ro, &bir2) && (bir2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
               bir2.nFileIndexLow == bir.nFileIndexLow && bir2.nFileIndexHigh == bir.nFileIndexHigh);
        if (ro != INVALID_HANDLE_VALUE) CloseHandle(ro);
        /* volume handle \\.\C: as hVolumeHint */
        HANDLE vol = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        RCHECK(vol != INVALID_HANDLE_VALUE);
        if (vol != INVALID_HANDLE_VALUE) {
            HANDLE vf = open_by_id(vol, FileIdType, &idc, 8, GENERIC_READ, 7, 0);
            char vb[8] = { 0 };
            RCHECK(vf != INVALID_HANDLE_VALUE && ReadFile(vf, vb, 8, &n, NULL) && n == 3 && !memcmp(vb, "vol", 3));
            if (vf != INVALID_HANDLE_VALUE) CloseHandle(vf);
            HANDLE vr = open_by_id(vol, FileIdType, &idroot, 8, GENERIC_READ, 7, FILE_FLAG_BACKUP_SEMANTICS);
            RCHECK(vr != INVALID_HANDLE_VALUE);
            if (vr != INVALID_HANDLE_VALUE) CloseHandle(vr);
            CloseHandle(vol);
        }
        /* \\.\NUL is not a filesystem handle */
        HANDLE hnul = CreateFileW(L"\\\\.\\NUL", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (hnul != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            RCHECK(open_by_id(hnul, FileIdType, &idc, 8, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
            CloseHandle(hnul);
        }
        /* FILE_FLAG_DELETE_ON_CLOSE via OpenFileById deletes the verified file on close */
        HANDLE hd = CreateFileW(cdel, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        BY_HANDLE_FILE_INFORMATION bid;
        RCHECK(hd != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hd, &bid));
        LONGLONG idd = (LONGLONG)bid.nFileIndexHigh << 32 | bid.nFileIndexLow;
        CloseHandle(hd);
        HANDLE hd2 = open_by_id(hc, FileIdType, &idd, 8, GENERIC_READ | DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE);
        RCHECK(hd2 != INVALID_HANDLE_VALUE && GetFileAttributesW(cdel) != INVALID_FILE_ATTRIBUTES);
        if (hd2 != INVALID_HANDLE_VALUE) CloseHandle(hd2);
        RCHECK(GetFileAttributesW(cdel) == INVALID_FILE_ATTRIBUTES);
        CloseHandle(hc);
        /* Low 3: OpenFileById when hint's own hard link was unlinked while a second hard link survives */
        {
            WCHAR hla[MAX_PATH], hlb[MAX_PATH];
            swprintf(hla, MAX_PATH, L"%ls\\hl_a.bin", cdir);
            swprintf(hlb, MAX_PATH, L"%ls\\hl_b.bin", cdir);
            HANDLE ha = CreateFileW(hla, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            BY_HANDLE_FILE_INFORMATION bih;
            RCHECK(ha != INVALID_HANDLE_VALUE && WriteFile(ha, "hl2", 3, &n, NULL) && GetFileInformationByHandle(ha, &bih));
            RCHECK(CreateHardLinkW(hlb, hla, NULL));
            RCHECK(DeleteFileW(hla));
            LONGLONG idh = (LONGLONG)bih.nFileIndexHigh << 32 | bih.nFileIndexLow;
            HANDLE hb = open_by_id(ha, FileIdType, &idh, 8, GENERIC_READ, 7, 0);
            char hbuf[8] = { 0 };
            RCHECK(hb != INVALID_HANDLE_VALUE && ReadFile(hb, hbuf, 8, &n, NULL) && n == 3 && !memcmp(hbuf, "hl2", 3));
            if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
            if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
            DeleteFileW(hlb);
        }
        DeleteFileW(cdel); DeleteFileW(cf); RemoveDirectoryW(csub); RemoveDirectoryW(cdir);
    }

#ifndef _WIN64
    /* M3 (i386): OpenFileById on a real C:\windows\system32 file must not be broken by WOW64 redirection */
    {
        typedef BOOL (WINAPI *wdis_t)(PVOID *);
        typedef BOOL (WINAPI *wrev_t)(PVOID);
        wdis_t pDis = (wdis_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection");
        wrev_t pRev = (wrev_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64RevertWow64FsRedirection");
        PVOID old_val = NULL;
        if (pDis && pRev && pDis(&old_val)) {
            WCHAR s32[MAX_PATH];
            swprintf(s32, MAX_PATH, L"C:\\windows\\system32\\tt_fid_w64_%lu.tmp", (unsigned long)GetCurrentProcessId());
            HANDLE hw = CreateFileW(s32, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            HANDLE hsys = CreateFileW(L"C:\\windows\\system32", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (hw != INVALID_HANDLE_VALUE && hsys != INVALID_HANDLE_VALUE) {
                RCHECK(WriteFile(hw, "w64", 3, &n, NULL));
                BY_HANDLE_FILE_INFORMATION biw;
                RCHECK(GetFileInformationByHandle(hw, &biw));
                LONGLONG idw = (LONGLONG)biw.nFileIndexHigh << 32 | biw.nFileIndexLow;
                CloseHandle(hw);
                /* re-enable WOW64 redirection before calling OpenFileById */
                pRev(old_val);
                HANDLE ow = open_by_id(hsys, FileIdType, &idw, 8, GENERIC_READ, 7, 0);
                char wb[8] = { 0 };
                RCHECK(ow != INVALID_HANDLE_VALUE && ReadFile(ow, wb, 8, &n, NULL) && n == 3 && !memcmp(wb, "w64", 3));
                if (ow != INVALID_HANDLE_VALUE) CloseHandle(ow);
                CloseHandle(hsys);
                if (pDis(&old_val)) { DeleteFileW(s32); pRev(old_val); }
            } else {
                if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
                if (hsys != INVALID_HANDLE_VALUE) CloseHandle(hsys);
                pRev(old_val);
            }
        }
    }
#endif

    /* Low 1: FindFirstFileNameW with a string straddling into an unmapped page -> ERROR_NOACCESS */
    {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        RCHECK(pg != NULL);
        if (pg) {
            DWORD oldp = 0;
            RCHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
            WCHAR *edge = (WCHAR *)(pg + 4096) - 1;
            *edge = L'x';   /* first WCHAR readable, next WCHAR in PAGE_NOACCESS */
            n = MAX_PATH;
            SetLastError(0);
            RCHECK(FindFirstFileNameW(edge, 0, &n, name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }
    return rfails - before;
}
/* GetFinalPathNameByHandle (bug: the name at open time, flags ignored), ReOpenFile, SetFileValidData, WinExec
 * (bug: not implemented) */
static int test_more_file_calls(void)
{
    int before = rfails;
    WCHAR full[MAX_PATH], full2[MAX_PATH], out[MAX_PATH], exp[MAX_PATH + 64], vol[64], dev[MAX_PATH];
    char aout[MAX_PATH], aexp[MAX_PATH + 8];
    HANDLE h = CreateFileW(L"fpn.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE);
    GetFullPathNameW(L"fpn.bin", MAX_PATH, full, NULL);
    GetFullPathNameW(L"fpn2.bin", MAX_PATH, full2, NULL);
    swprintf(exp, MAX_PATH + 64, L"\\\\?\\%ls", full);
    DWORD len = (DWORD)wcslen(exp);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, 0) == len && !lstrcmpiW(out, exp));
    for (int i = 0; i < MAX_PATH; i++) out[i] = 0x1111;
    RCHECK(GetFinalPathNameByHandleW(h, out, len, 0) == len + 1 && out[0] == 0x1111);       /* too small: untouched */
    RCHECK(GetFinalPathNameByHandleW(h, NULL, 0, 0) == len + 1);
    RCHECK(GetFinalPathNameByHandleW(h, out, len + 1, 0) == len && !out[len] && out[len + 1] == 0x1111);
    /* renamed while open: the name it has now */
    RCHECK(MoveFileW(L"fpn.bin", L"fpn2.bin"));
    swprintf(exp, MAX_PATH + 64, L"\\\\?\\%ls", full2);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, FILE_NAME_NORMALIZED) == wcslen(exp) && !lstrcmpiW(out, exp));
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, FILE_NAME_OPENED) == wcslen(exp) && !lstrcmpiW(out, exp));
    WCHAR root[4] = { full2[0], ':', '\\', 0 }, drive[3] = { full2[0], ':', 0 };
    RCHECK(GetVolumeNameForVolumeMountPointW(root, vol, 64));
    vol[wcslen(vol) - 1] = 0;
    swprintf(exp, MAX_PATH + 64, L"%ls%ls", vol, full2 + 2);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, VOLUME_NAME_GUID) == wcslen(exp) && !lstrcmpiW(out, exp));
    SetLastError(0);
    RCHECK(GetFinalPathNameByHandleW(h, out, 5, VOLUME_NAME_GUID) == wcslen(exp) + 1 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    RCHECK(QueryDosDeviceW(drive, dev, MAX_PATH));
    swprintf(exp, MAX_PATH + 64, L"%ls%ls", dev, full2 + 2);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, VOLUME_NAME_NT) == wcslen(exp) && !lstrcmpiW(out, exp));
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, VOLUME_NAME_NONE) == wcslen(full2 + 2) && !lstrcmpiW(out, full2 + 2));
    snprintf(aexp, sizeof aexp, "\\\\?\\%ls", full2);
    RCHECK(GetFinalPathNameByHandleA(h, aout, MAX_PATH, 0) == strlen(aexp) && !lstrcmpiA(aout, aexp));
    aout[0] = 0x11;
    RCHECK(GetFinalPathNameByHandleA(h, aout, 4, 0) == strlen(aexp) && aout[0] == 0x11);
    SetLastError(0);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    swprintf(exp, MAX_PATH + 64, L"\\\\?\\%ls", full2);
    SetLastError(0xdead);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, 0x10) == wcslen(exp) && !lstrcmpiW(out, exp) && GetLastError() == 0);
    SetLastError(0xdead);
    RCHECK(GetFinalPathNameByHandleW(h, out, MAX_PATH, 0x100) == wcslen(exp) && !lstrcmpiW(out, exp) && GetLastError() == 0);
    SetLastError(0);
    RCHECK(GetFinalPathNameByHandleW(INVALID_HANDLE_VALUE, out, MAX_PATH, 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    RCHECK(GetFinalPathNameByHandleA((HANDLE)(ULONG_PTR)0xdead0, aout, MAX_PATH, 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        RCHECK(ro != NULL);
        if (ro) {
            SetLastError(0);
            RCHECK(GetFinalPathNameByHandleW(h, (WCHAR *)ro, MAX_PATH, 0) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            RCHECK(GetFinalPathNameByHandleA(h, (char *)ro, MAX_PATH, 0) == 0 && GetLastError() == ERROR_NOACCESS);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    /* a name that really ends in " (deleted)" keeps it (bug: cut off); an unlinked file keeps its old name */
    {
        HANDLE d = CreateFileW(L"save (deleted)", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        WCHAR dfull[MAX_PATH]; GetFullPathNameW(L"save (deleted)", MAX_PATH, dfull, NULL);
        RCHECK(d != INVALID_HANDLE_VALUE && GetFinalPathNameByHandleW(d, out, MAX_PATH, VOLUME_NAME_NONE) && !lstrcmpiW(out, dfull + 2));
        CloseHandle(d);
        DeleteFileW(L"save (deleted)");
        d = CreateFileW(L"gone.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        GetFullPathNameW(L"gone.bin", MAX_PATH, dfull, NULL);
        RCHECK(d != INVALID_HANDLE_VALUE && DeleteFileW(L"gone.bin"));
        RCHECK(GetFinalPathNameByHandleW(d, out, MAX_PATH, VOLUME_NAME_NONE) && !lstrcmpiW(out, dfull + 2));
        CloseHandle(d);
    }
    /* ReOpenFile: a new open of the same file (renamed since), with its own access, checked like CreateFile */
    HANDLE r = ReOpenFile(h, GENERIC_WRITE, 7, 0);
    DWORD n;
    RCHECK(r != INVALID_HANDLE_VALUE && r != h && WriteFile(r, "reopen", 6, &n, NULL) && n == 6);
    char b[8] = { 0 };
    RCHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0 && ReadFile(h, b, 6, &n, NULL) && n == 6 && !memcmp(b, "reopen", 6));
    SetLastError(0);
    RCHECK(!ReadFile(r, b, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);         /* write-only */
    RCHECK(GetFinalPathNameByHandleW(r, out, MAX_PATH, VOLUME_NAME_NONE) && !lstrcmpiW(out, full2 + 2));
    CloseHandle(r);
    SetLastError(0);
    HANDLE ro = CreateFileW(L"fpn2.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(ro == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);       /* h writes */
    CloseHandle(h);
    ro = CreateFileW(L"fpn2.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(ro != INVALID_HANDLE_VALUE);
    SetLastError(0);
    RCHECK(ReOpenFile(ro, GENERIC_WRITE, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    r = ReOpenFile(ro, GENERIC_READ, 7, 0);
    RCHECK(r != INVALID_HANDLE_VALUE);
    CloseHandle(r);
    SetLastError(0);
    RCHECK(ReOpenFile(ro, GENERIC_READ, 7, FILE_ATTRIBUTE_NORMAL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    RCHECK(ReOpenFile((HANDLE)(ULONG_PTR)0xdead0, GENERIC_READ, 7, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ro);
    HANDLE dir = CreateFileW(L".", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SetLastError(0);
    RCHECK(dir != INVALID_HANDLE_VALUE && ReOpenFile(dir, GENERIC_READ, 7, FILE_FLAG_BACKUP_SEMANTICS) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(dir);
    h = CreateFileW(L"fpn2.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    r = ReOpenFile(h, GENERIC_READ, 7, FILE_FLAG_DELETE_ON_CLOSE);
    RCHECK(r != INVALID_HANDLE_VALUE);
    CloseHandle(r); CloseHandle(h);
    RCHECK(GetFileAttributesW(L"fpn2.bin") == INVALID_FILE_ATTRIBUTES);                    /* deleted on close */
    /* a transfer without the access: ERROR_ACCESS_DENIED (bug: ERROR_INVALID_HANDLE from the host's EBADF) */
    h = CreateFileW(L"acc.bin", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    SetLastError(0);
    RCHECK(h != INVALID_HANDLE_VALUE && !ReadFile(h, b, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED && n == 0);
    CloseHandle(h);
    h = CreateFileW(L"acc.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    RCHECK(h != INVALID_HANDLE_VALUE && !WriteFile(h, "x", 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED && n == 0);
    CloseHandle(h);
    DeleteFileW(L"acc.bin");
    /* SetFileValidData: the privilege first, then only the file size is a valid length here */
    h = CreateFileW(L"vdl.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(SetFilePointer(h, 4096, NULL, FILE_BEGIN) == 4096 && SetEndOfFile(h));
    SetLastError(0);
    RCHECK(!SetFileValidData(h, 4096) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1 };
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    RCHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok) && LookupPrivilegeValueA(NULL, "SeManageVolumePrivilege", &tp.Privileges[0].Luid));
    if (AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS) {   /* elevated */
        RCHECK(SetFileValidData(h, 4096));
        SetLastError(0);
        RCHECK(!SetFileValidData(h, 8192) && GetLastError() == ERROR_INVALID_PARAMETER);   /* beyond the end */
        SetLastError(0);
        /* preallocate, then raise the valid length as the writes go (bug: only the size itself was accepted) */
        RCHECK(SetFilePointer(h, 1 << 20, NULL, FILE_BEGIN) == 1 << 20 && SetEndOfFile(h));
        RCHECK(SetFileValidData(h, 64 << 10) && SetFileValidData(h, 512 << 10) && SetFileValidData(h, 1 << 20));
        SetLastError(0);
        RCHECK(!SetFileValidData(h, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        RCHECK(!SetFileValidData(h, -5) && GetLastError() == ERROR_INVALID_PARAMETER);
        HANDLE rd = CreateFileW(L"vdl.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(0);
        RCHECK(!SetFileValidData(rd, 4096) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(rd);
        SetLastError(0);
        RCHECK(!SetFileValidData((HANDLE)(ULONG_PTR)0xdead0, 0) && GetLastError() == ERROR_INVALID_HANDLE);
        tp.Privileges[0].Attributes = 0;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    } else printf("SetFileValidData: not elevated, privilege checks only\n");
    CloseHandle(tok); CloseHandle(h);
    DeleteFileW(L"vdl.bin");
    /* WinExec: 33 after the start, an error below 32 */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" share-delete nothing", self);
    RCHECK(WinExec(cmd, SW_HIDE) == 33);
    RCHECK(WinExec("titania-no-such-program.exe", SW_SHOW) == ERROR_FILE_NOT_FOUND);
    return rfails != before;
}


/* review fixes: a thread suspended inside the lock check, the kernel locks never pass through "unlocked" */
static volatile LONG susp_stop;
static HANDLE susp_data;
static DWORD WINAPI susp_reader(void *p)
{
    (void)p;
    char b[16]; DWORD n; OVERLAPPED ov;
    while (!susp_stop) { memset(&ov, 0, sizeof ov); ReadFile(susp_data, b, sizeof b, &n, &ov); }
    return 0;
}
/* child: a lock on an unrelated file, one thread transferring, the main thread suspending it and writing */
static int susp_child(void)
{
    HANDLE l = CreateFileA("susp_lock.bin", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL);
    susp_data = CreateFileA("susp_data.bin", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE w = CreateFileA("susp_out.bin", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(susp_data, "0123456789abcdef0123456789abcdef", 32, &n, NULL); WriteFile(l, "x", 1, &n, NULL);
    if (!LockFile(l, 0, 0, 1, 0)) return 2;
    HANDLE t[3];
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, susp_reader, NULL, 0, NULL);
    DWORD until = GetTickCount() + 1700;   /* (thrice: 5.1 s total across 3 entries) */
    for (int i = 0; (LONG)(GetTickCount() - until) < 0; i++) {
        HANDLE x = t[i % 3];
        SuspendThread(x);
        CONTEXT c; c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(x, &c);   /* stopped now */
        if (!WriteFile(w, "y", 1, &n, NULL)) return 3;
        ResumeThread(x);
        if (!(i & 15)) Sleep(0);
    }
    susp_stop = 1;
    WaitForMultipleObjects(3, t, TRUE, 5000);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    CloseHandle(w); CloseHandle(susp_data); CloseHandle(l);
    return 0;
}
/* child: tries to lock [off, off + len) in another process for ms milliseconds; 1 when it ever got it */
static int spin_child(const char *path, int excl, DWORD off, DWORD len, DWORD ms)
{
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 10;
    DWORD end = GetTickCount() + ms;
    int got = 0;
    while ((LONG)(GetTickCount() - end) < 0 && !got) {
        OVERLAPPED o = { 0 }; o.Offset = off;
        if (LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY | (excl ? LOCKFILE_EXCLUSIVE_LOCK : 0), 0, len, 0, &o)) { got = 1; UnlockFileEx(h, 0, len, 0, &o); }
    }
    CloseHandle(h);
    return got;
}
static DWORD start_child(const char *args, PROCESS_INFORMATION *pi)
{
    char self[MAX_PATH], cmd[2 * MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si = { sizeof si };
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}
static DWORD finish_child(PROCESS_INFORMATION *pi, DWORD ms)   /* the exit code, or 0xDEAD after killing a hung child */
{
    DWORD code = 0xDEAD;
    if (WaitForSingleObject(pi->hProcess, ms) == WAIT_OBJECT_0) GetExitCodeProcess(pi->hProcess, &code);
    else { TerminateProcess(pi->hProcess, 0xDEAD); WaitForSingleObject(pi->hProcess, 5000); }
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
    return code;
}
static void test_suspended_io(void)
{
    PROCESS_INFORMATION pi;
    /* bug: SuspendThread of a thread inside the lock check (a lock held anywhere) hung every other transfer */
    RCHECK(start_child("susp-io", &pi) && finish_child(&pi, 30000) == 0);
}
/* 5.1 s of it, in three entries */
static void suspended_io_1(void) { test_suspended_io(); }
static void suspended_io_2(void) { test_suspended_io(); }
static void suspended_io_3(void) { test_suspended_io(); }
static void test_lock_review_fixes(void)
{
    PROCESS_INFORMATION pi;
    /* bug: an unlock dropped the kernel lock over the whole range and re-applied what stays, a shared lock over the
     * handle's own exclusive one downgraded it for a moment: another process could get in between */
    char full[MAX_PATH], args[MAX_PATH + 64];
    HANDLE a = CreateFileA("lockgap.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    GetFullPathNameA("lockgap.bin", MAX_PATH, full, NULL);
    OVERLAPPED o = { 0 };
    o.Offset = 100;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 20, 0, &o));            /* shared [100, 120) stays */
    snprintf(args, sizeof args, "lock-spin \"%s\" 1 112 1 1500", full);
    RCHECK(start_child(args, &pi));
    for (int i = 0; WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && i < 2000000; i++) {
        o.Offset = 110;                                                       /* shared [110, 130) over it, and away */
        if (LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 20, 0, &o)) UnlockFileEx(a, 0, 20, 0, &o);
    }
    RCHECK(finish_child(&pi, 10000) == 0);
    o.Offset = 100;
    RCHECK(UnlockFileEx(a, 0, 20, 0, &o));
    RCHECK(LockFile(a, 200, 0, 10, 0));                                        /* exclusive [200, 210) stays */
    snprintf(args, sizeof args, "lock-spin \"%s\" 0 205 1 1500", full);
    RCHECK(start_child(args, &pi));
    for (int i = 0; WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && i < 2000000; i++) {
        o.Offset = 205;                                                       /* a shared lock of its own on top, and away */
        if (LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 2, 0, &o)) UnlockFileEx(a, 0, 2, 0, &o);
    }
    RCHECK(finish_child(&pi, 10000) == 0);
    snprintf(args, sizeof args, "lock-spin \"%s\" 0 205 1 200", full);
    RCHECK(start_child(args, &pi) && finish_child(&pi, 10000) == 0);           /* still exclusive */
    RCHECK(UnlockFile(a, 200, 0, 10, 0));
    RCHECK(start_child(args, &pi) && finish_child(&pi, 10000) == 1);           /* free */
    CloseHandle(a);
    DeleteFileA("lockgap.bin");
    /* devices take no byte-range locks (bug: LockFile on NUL succeeded) */
    HANDLE nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    RCHECK(nul != INVALID_HANDLE_VALUE && !LockFile(nul, 0, 0, 1, 0) && GetLastError() == ERROR_INVALID_FUNCTION);
    CloseHandle(nul);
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
    if (!strcmp(argv[1], "share-dispose") && argc >= 3) {   /* share-dispose <inherited handle>: delete through it */
        HANDLE h = (HANDLE)(ULONG_PTR)strtoull(argv[2], NULL, 0);
        FILE_DISPOSITION_INFO di = { TRUE };
        BOOL ok = SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di);
        DWORD e = GetLastError();
        CloseHandle(h);
        return ok ? 0 : (int)e;
    }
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
    if (!strcmp(argv[1], "io-try") && argc >= 6) {   /* io-try <path> <write> <offset> <len>: 0 or the error */
        HANDLE h = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return 1000 + (int)GetLastError();
        static char b[4096]; OVERLAPPED o = { 0 }; DWORD n;
        o.Offset = strtoul(argv[4], NULL, 0);
        DWORD len = strtoul(argv[5], NULL, 0);
        BOOL ok = atoi(argv[3]) ? WriteFile(h, b, len, &n, &o) : ReadFile(h, b, len, &n, &o);
        DWORD e = ok ? (n == len ? 0 : 3000 + n) : GetLastError();
        CloseHandle(h);
        return (int)e;
    }
    if (!strcmp(argv[1], "susp-io")) return susp_child();
    if (!strcmp(argv[1], "lock-spin") && argc >= 7) return spin_child(argv[2], atoi(argv[3]), strtoul(argv[4], NULL, 0), strtoul(argv[5], NULL, 0), strtoul(argv[6], NULL, 0));
    if (!strcmp(argv[1], "lock-hold") && argc >= 4) {   /* lock-hold <path> <event>: locks [500, 510), signals, waits to be killed */
        HANDLE h = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        if (h == INVALID_HANDLE_VALUE || !ev || !LockFile(h, 500, 0, 10, 0)) return 1;
        SetEvent(ev);
        Sleep(60000);
        return 0;
    }
    if (!strcmp(argv[1], "share-hold") && argc >= 4) {
        HANDLE h = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        if (h == INVALID_HANDLE_VALUE || !ev) return 1;
        SetEvent(ev);
        Sleep(60000);
        return 0;
    }
    if (!strcmp(argv[1], "share-evict-cycle") && argc >= 4) {   /* open+close prefix_00..prefix_N-1 to evict 00's lock file */
        int n = atoi(argv[3]);
        char p[MAX_PATH];
        for (int i = 0; i < n; i++) {
            snprintf(p, sizeof p, "%s_%02d.bin", argv[2], i);
            HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        return 0;
    }
    if (!strcmp(argv[1], "share-evict-churn") && argc >= 5) {   /* rapid open+close past IDLE_MAX in forward or reverse */
        int n = atoi(argv[3]), rev = atoi(argv[4]);
        char p[MAX_PATH];
        for (int round = 0; round < 5; round++) {
            for (int k = 0; k < n; k++) {
                int i = rev ? (n - 1 - k) : k;
                snprintf(p, sizeof p, "%s_%02d.bin", argv[2], i);
                HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
                if (h == INVALID_HANDLE_VALUE) return 1;
                CloseHandle(h);
            }
        }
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

/* rapid eviction past IDLE_MAX (32) across processes: neither ABBA deadlock nor unlinking another
 * process's newly created active lock file (audit H5) */
static void test_share_eviction(void)
{
    const int N = 44;
    char dir[MAX_PATH], base[MAX_PATH], p[MAX_PATH], p0[MAX_PATH], self[MAX_PATH], args[MAX_PATH + 64], cmd[2 * MAX_PATH + 64];
    GetCurrentDirectoryA(MAX_PATH, dir);
    snprintf(base, sizeof base, "%s\\evict", dir);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    for (int i = 0; i < N; i++) { snprintf(p, sizeof p, "%s_%02d.bin", base, i); make_file(p); }
    snprintf(p0, sizeof p0, "%s_00.bin", base);
    /* 1. Active lock-file unlink race: parent caches evict_00 idle, child1 evicts & unlinks old lock file,
     * child2 opens evict_00 exclusively (fresh lock inode), parent evicts stale idle entry -> must NOT unlink child2's lock */
    HANDLE h = CreateFileA(p0, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    SCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    snprintf(args, sizeof args, "share-evict-cycle \"%s\" %d", base, N);
    SCHECK(run_child(args) == 0);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "titania_evict_hold");
    snprintf(cmd, sizeof cmd, "\"%s\" share-hold \"%s\" titania_evict_hold", self, p0);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    SCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    SCHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    /* evict p0's stale idle entry from parent's idle list */
    for (int i = 1; i < N; i++) {
        snprintf(p, sizeof p, "%s_%02d.bin", base, i);
        HANDLE hi = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        SCHECK(hi != INVALID_HANDLE_VALUE);
        if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);
    }
    /* child2's exclusive hold must still be enforced for both parent and a third process */
    SetLastError(0);
    SCHECK(CreateFileA(p0, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    snprintf(args, sizeof args, "share-open \"%s\" 0x%lx 1", p0, (unsigned long)GENERIC_READ);
    SCHECK(run_child(args) == ERROR_SHARING_VIOLATION);
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(ev);
    /* 2. Cross-process opposite-order eviction past IDLE_MAX: must finish quickly with no ABBA deadlock */
    PROCESS_INFORMATION cp[2];
    for (int c = 0; c < 2; c++) {
        snprintf(cmd, sizeof cmd, "\"%s\" share-evict-churn \"%s\" %d %d", self, base, N, c);
        SCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &cp[c]));
    }
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < N; i++) {
            snprintf(p, sizeof p, "%s_%02d.bin", base, i);
            HANDLE hi = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            SCHECK(hi != INVALID_HANDLE_VALUE);
            if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);
        }
    }
    for (int c = 0; c < 2; c++) {
        DWORD w = WaitForSingleObject(cp[c].hProcess, 20000);
        DWORD ec = 99;
        if (w == WAIT_OBJECT_0) GetExitCodeProcess(cp[c].hProcess, &ec);
        else TerminateProcess(cp[c].hProcess, 1);
        SCHECK(w == WAIT_OBJECT_0 && ec == 0);
        CloseHandle(cp[c].hThread); CloseHandle(cp[c].hProcess);
    }
    for (int i = 0; i < N; i++) { snprintf(p, sizeof p, "%s_%02d.bin", base, i); DeleteFileA(p); }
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
    SetLastError(0);                                         /* there, but delete-pending: STATUS_DELETE_PENDING (Sweep 54) */
    SCHECK(!exists("doc.bin") && GetLastError() == ERROR_ACCESS_DENIED);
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
    SetLastError(0);                                         /* still delete-pending through h2 */
    SCHECK(!exists("disp.bin") && GetLastError() == ERROR_ACCESS_DENIED);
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
    SCHECK(rename_by_handle(h, FileRenameInfo, 0, L"ren_d.bin") && gone("ren_c.bin") && exists("ren_d.bin"));   /* a bare name: the current directory */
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
    /* a case change of one name renames it, Windows keeps the new case (bug: a no-op, the old case stayed); the
     * same name is a successful no-op; trailing dots and blanks of the new name are dropped */
    make_file("ren_case.bin"); CreateDirectoryA("ren_cdir", NULL);
    WIN32_FIND_DATAA fd; HANDLE fh;
    SCHECK(MoveFileA("ren_case.bin", "REN_Case.BIN"));
    fh = FindFirstFileA("ren_case.bin", &fd); SCHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "REN_Case.BIN")); FindClose(fh);
    SCHECK(MoveFileExA("REN_Case.BIN", "ren_CASE.bin. .", 0));
    fh = FindFirstFileA("ren_case.bin", &fd); SCHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "ren_CASE.bin")); FindClose(fh);
    SCHECK(MoveFileA("ren_CASE.bin", "ren_CASE.bin") && exists("ren_CASE.bin"));
    SCHECK(MoveFileW(L"ren_cdir", L"REN_CDIR"));
    fh = FindFirstFileA("ren_cdir", &fd); SCHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "REN_CDIR") && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)); FindClose(fh);
    /* a literal name (wave 819: one stat, no directory scan): exactly one entry, its size; a missing one
     * ERROR_FILE_NOT_FOUND, in a missing directory ERROR_PATH_NOT_FOUND */
    fh = FindFirstFileA("REN_CASE.bin", &fd);
    SCHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "ren_CASE.bin") && !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    SetLastError(0);
    SCHECK(fh != INVALID_HANDLE_VALUE && !FindNextFileA(fh, &fd) && GetLastError() == ERROR_NO_MORE_FILES);
    FindClose(fh);
    SetLastError(0);
    SCHECK(FindFirstFileA("ren_cdir\\no_such.bin", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    SCHECK(FindFirstFileA("ren_no_dir\\no_such.bin", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    make_file("ren_other.bin");
    SetLastError(0);
    SCHECK(!MoveFileA("ren_other.bin", "REN_CASE.BIN") && GetLastError() == ERROR_ALREADY_EXISTS && exists("ren_other.bin"));   /* another file's name */
    DeleteFileA("ren_case.bin"); DeleteFileA("ren_other.bin"); RemoveDirectoryA("ren_cdir");
    /* two hard links of one file are two names (bug, review 221 L4: counted as the same name, MoveFile "succeeded"
     * and both stayed): without REPLACE_EXISTING ERROR_ALREADY_EXISTS, with it the source name goes */
    make_file("ren_hl1.bin");
    if (CreateHardLinkA("ren_hl2.bin", "ren_hl1.bin", NULL)) {
        SetLastError(0);
        SCHECK(!MoveFileA("ren_hl1.bin", "ren_hl2.bin") && GetLastError() == ERROR_ALREADY_EXISTS && exists("ren_hl1.bin") && exists("ren_hl2.bin"));
        SCHECK(!MoveFileA("ren_hl1.bin", "REN_HL2.BIN") && exists("ren_hl1.bin"));
        SCHECK(MoveFileExA("ren_hl1.bin", "ren_hl2.bin", MOVEFILE_REPLACE_EXISTING) && !exists("ren_hl1.bin") && exists("ren_hl2.bin"));
        CreateDirectoryA("ren_hld", NULL);
        SCHECK(CreateHardLinkA("ren_hld\\ren_hl2.bin", "ren_hl2.bin", NULL));                  /* the same leaf in another directory */
        SetLastError(0);
        SCHECK(!MoveFileA("ren_hl2.bin", "ren_hld\\REN_HL2.BIN") && GetLastError() == ERROR_ALREADY_EXISTS && exists("ren_hl2.bin"));
        SCHECK(MoveFileExA("ren_hl2.bin", "ren_hld\\ren_hl2.bin", MOVEFILE_REPLACE_EXISTING) && !exists("ren_hl2.bin") && exists("ren_hld\\ren_hl2.bin"));
        DeleteFileA("ren_hld\\ren_hl2.bin"); RemoveDirectoryA("ren_hld");
    } else { printf("FAIL CreateHardLink: %lu\n", GetLastError()); sfails++; }
    DeleteFileA("ren_hl1.bin"); DeleteFileA("ren_hl2.bin");
    /* a directory onto another file system: ERROR_NOT_SAME_DEVICE also with MOVEFILE_COPY_ALLOWED (review 221 L2) */
    if (GetFileAttributesA("Z:\\dev\\shm") != INVALID_FILE_ATTRIBUTES) {
        char shmd[64]; snprintf(shmd, sizeof shmd, "Z:\\dev\\shm\\ren-%lu", GetCurrentProcessId());
        CreateDirectoryA("ren_xdir", NULL); make_file("ren_xf.bin");
        SetLastError(0);
        BOOL other_fs = !MoveFileExA("ren_xf.bin", shmd, 0) && GetLastError() == ERROR_NOT_SAME_DEVICE;   /* the build may live on tmpfs */
        DeleteFileA("ren_xf.bin");
        SetLastError(0);
        if (other_fs) SCHECK(!MoveFileExA("ren_xdir", shmd, MOVEFILE_COPY_ALLOWED) && GetLastError() == ERROR_NOT_SAME_DEVICE && exists("ren_xdir") && !exists(shmd));
        RemoveDirectoryA("ren_xdir"); RemoveDirectoryA(shmd);
    }
    /* a name longer than the file system takes: ERROR_FILENAME_EXCED_RANGE (bug: Linux's ENAMETOOLONG became
     * ERROR_GEN_FAILURE, which the CRT then reported as EACCES) */
    char longname[300]; memset(longname, 'n', 299); longname[299] = 0;
    SetLastError(0);
    SCHECK(!CreateDirectoryA(longname, NULL) && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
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
    SCHECK(CreateFileA("pe_dir\\f.bin\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\nothere\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    SCHECK(CreateFileA("pe_dir\\new.bin\\", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY && gone("pe_dir\\new.bin"));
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

/* GetDriveType / GetLogicalDrives: bug: every path was DRIVE_FIXED, missing drives and directories too */
static int test_drive_types(void)
{
    int f = 0;
#define DCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); f++; } } while (0)
    DWORD m = GetLogicalDrives();
    DCHECK((m & (1u << 2)) && (m & (1u << 25)));               /* C: and Z: */
    char missing[] = "?:\\";
    for (int i = 3; i < 25; i++) if (!(m & (1u << i))) { missing[0] = (char)('A' + i); break; }
    DCHECK(missing[0] != '?');
    DCHECK(GetDriveTypeA("C:\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA("c:\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA("C:") == DRIVE_FIXED);
    DCHECK(GetDriveTypeW(L"C:\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeW(L"\\\\?\\C:\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA(NULL) == DRIVE_FIXED);                 /* the current directory's drive */
    DCHECK(GetDriveTypeA("Z:\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA("\\") == DRIVE_FIXED);                 /* the current drive's root */
    /* a directory with a trailing backslash is its volume's (Windows 10.0.26100); without one it is no root */
    DCHECK(GetDriveTypeA("C:\\windows\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA("Z:\\tmp\\") == DRIVE_FIXED);       /* Z: below the root: /tmp's volume (tmpfs: fixed) */
    DCHECK(GetDriveTypeW(L"C:\\windows\\system32\\") == DRIVE_FIXED);
    DCHECK(GetDriveTypeA("C:\\windows") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA(".") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA("C") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA("C?") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA("?") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA(missing) == DRIVE_NO_ROOT_DIR);         /* no such drive */
    missing[2] = 0;
    DCHECK(GetDriveTypeA(missing) == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA("C:\\no_such_dir_titania\\") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeA("C:\\windows\\system32\\kernel32.dll") == DRIVE_NO_ROOT_DIR);   /* a file is no root */
    DCHECK(GetDriveTypeA("") == DRIVE_NO_ROOT_DIR);
    DCHECK(GetDriveTypeW(L"\\\\no_server\\share\\") == DRIVE_NO_ROOT_DIR);
    char strs[26 * 4 + 1];
    DWORD n = GetLogicalDriveStringsA(sizeof strs, strs), bits = 0;
    for (char *p = strs; p < strs + n && *p; p += strlen(p) + 1) bits |= 1u << ((*p | 0x20) - 'a');
    DCHECK(n && bits == m);                                      /* the same drives */
    /* FindFirstStreamW / FindNextStreamW (unresolved before): the unnamed data stream only */
    WIN32_FIND_STREAM_DATA sd;
    HANDLE sf = CreateFileA("stream.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr; WriteFile(sf, "12345", 5, &wr, NULL); CloseHandle(sf);
    memset(&sd, 0xcc, sizeof sd);
    HANDLE fs = FindFirstStreamW(L"stream.bin", FindStreamInfoStandard, &sd, 0);
    DCHECK(fs != INVALID_HANDLE_VALUE && sd.StreamSize.QuadPart == 5 && !wcscmp(sd.cStreamName, L"::$DATA"));
    SetLastError(0);
    DCHECK(!FindNextStreamW(fs, &sd) && GetLastError() == ERROR_HANDLE_EOF);
    WIN32_FIND_DATAW fdw;
    DCHECK(!FindNextFileW(fs, &fdw));                           /* no crash on the wrong kind of find handle */
    DCHECK(FindClose(fs));
    SetLastError(0);
    DCHECK(FindFirstStreamW(L"no_such_stream_file.bin", FindStreamInfoStandard, &sd, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    DCHECK(FindFirstStreamW(L"C:\\windows", FindStreamInfoStandard, &sd, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_HANDLE_EOF);   /* a directory */
    SetLastError(0);
    DCHECK(FindFirstStreamW(L"stream.bin", FindStreamInfoMaxInfoLevel, &sd, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    DCHECK(FindFirstStreamW(L"stream.bin", FindStreamInfoStandard, &sd, 1) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    DCHECK(!FindNextStreamW((HANDLE)(ULONG_PTR)0xdead0, &sd) && GetLastError() == ERROR_INVALID_HANDLE);
    DeleteFileA("stream.bin");
#undef DCHECK
    return f;
}
/* B2: GetTempFileNameA/W. Bugs: a long directory overflowed a stack buffer (and a name that did not fit
 * left the output unwritten but returned non-zero); with unique == 0 one number was tried and returned even
 * when that file already existed; a NULL directory crashed */
static int test_temp_file_name(void)
{
    int fails0 = sfails;
    WCHAR cwd[MAX_PATH], dir[MAX_PATH], out[MAX_PATH], out2[MAX_PATH], lng[700];
    char dirA[MAX_PATH], outA[MAX_PATH], lngA[700];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    swprintf(dir, MAX_PATH, L"%ls\\tfn_dir", cwd);
    CreateDirectoryW(dir, NULL);
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dirA, MAX_PATH, NULL, NULL);
    /* NULL directory or buffer */
    SetLastError(0);
    SCHECK(GetTempFileNameW(NULL, L"tfn", 0, out) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    SCHECK(GetTempFileNameA(NULL, "tfn", 0, outA) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    SCHECK(GetTempFileNameW(dir, L"tfn", 5, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a directory longer than MAX_PATH - 14: ERROR_BUFFER_OVERFLOW, the buffer untouched */
    wcscpy(lng, L"C:\\");
    for (int i = 3; i < 300; i++) lng[i] = 'a';
    lng[300] = 0;
    out[0] = 'X'; out[1] = 0;
    SetLastError(0);
    SCHECK(GetTempFileNameW(lng, L"tfn", 0, out) == 0 && GetLastError() == ERROR_BUFFER_OVERFLOW && out[0] == 'X');
    SetLastError(0);
    SCHECK(GetTempFileNameW(lng, L"tfn", 7, out) == 0 && GetLastError() == ERROR_BUFFER_OVERFLOW && out[0] == 'X');
    for (int i = 300; i < 690; i++) lng[i] = 0xE9;   /* non-ASCII: grows in UTF-8 */
    lng[690] = 0;
    SetLastError(0);
    SCHECK(GetTempFileNameW(lng, L"tfn", 0, out) == 0 && GetLastError() == ERROR_BUFFER_OVERFLOW && out[0] == 'X');
    memset(lngA, 'b', 699); lngA[0] = 'C'; lngA[1] = ':'; lngA[2] = '\\'; lngA[699] = 0;
    outA[0] = 'X'; outA[1] = 0;
    SetLastError(0);
    SCHECK(GetTempFileNameA(lngA, "tfn", 0, outA) == 0 && GetLastError() == ERROR_BUFFER_OVERFLOW && outA[0] == 'X');
    /* the limit: 246 characters are checked further (missing: ERROR_DIRECTORY), 247 are too long */
    lng[246] = 0;
    for (int i = 3; i < 246; i++) lng[i] = 'c';
    SetLastError(0);
    SCHECK(GetTempFileNameW(lng, L"tfn", 1, out) == 0 && GetLastError() == ERROR_DIRECTORY);
    lng[246] = 'c'; lng[247] = 0;
    SetLastError(0);
    SCHECK(GetTempFileNameW(lng, L"tfn", 1, out) == 0 && GetLastError() == ERROR_BUFFER_OVERFLOW);
    /* a missing directory (Wine's path.c) */
    WCHAR missing[MAX_PATH]; swprintf(missing, MAX_PATH, L"%ls\\no_such_dir", dir);
    SetLastError(0);
    SCHECK(GetTempFileNameW(missing, L"tfn", 0, out) == 0 && GetLastError() == ERROR_DIRECTORY);
    SetLastError(0);
    SCHECK(GetTempFileNameW(missing, L"tfn", 3, out) == 0 && GetLastError() == ERROR_DIRECTORY);
    /* unique != 0: the name only, nothing created, the number cut to 16 bits */
    WCHAR want[MAX_PATH]; swprintf(want, MAX_PATH, L"%ls\\tfn2345.tmp", dir);
    SCHECK(GetTempFileNameW(dir, L"tfnlong", 0x12345, out) == 0x2345 && !wcscmp(out, want));
    SCHECK(GetFileAttributesW(out) == INVALID_FILE_ATTRIBUTES);
    WCHAR dirsep[MAX_PATH]; swprintf(dirsep, MAX_PATH, L"%ls\\", dir);
    swprintf(want, MAX_PATH, L"%ls\\AB.tmp", dir);
    SCHECK(GetTempFileNameW(dirsep, NULL, 0xAB, out) == 0xAB && !wcscmp(out, want));
    /* unique == 0: a new empty file each time, different names */
    UINT u1 = GetTempFileNameW(dir, L"tfn", 0, out), u2 = GetTempFileNameW(dir, L"tfn", 0, out2);
    SCHECK(u1 && u2 && u1 != u2 && wcscmp(out, out2));
    swprintf(want, MAX_PATH, L"%ls\\tfn%X.tmp", dir, u1);
    SCHECK(!wcscmp(out, want));
    SCHECK(GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(out2) != INVALID_FILE_ATTRIBUTES);
    /* files with the next numbers already exist: skipped, never handed out again */
    WCHAR taken[3][MAX_PATH];
    for (int i = 0; i < 3; i++) {
        swprintf(taken[i], MAX_PATH, L"%ls\\tfn%X.tmp", dir, (u2 + 1 + i) & 0xFFFF);
        HANDLE h = CreateFileW(taken[i], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        DWORD w = 0;
        SCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "x", 1, &w, NULL));
        CloseHandle(h);
    }
    WCHAR out3[MAX_PATH];
    UINT u3 = GetTempFileNameW(dir, L"tfn", 0, out3);
    SCHECK(u3 && u3 != u1 && u3 != u2);
    for (int i = 0; i < 3; i++) SCHECK(wcscmp(out3, taken[i]));
    WIN32_FILE_ATTRIBUTE_DATA ad;
    SCHECK(GetFileAttributesExW(out3, GetFileExInfoStandard, &ad) && ad.nFileSizeLow == 0);
    for (int i = 0; i < 3; i++) SCHECK(GetFileAttributesExW(taken[i], GetFileExInfoStandard, &ad) && ad.nFileSizeLow == 1);
    /* the A form */
    UINT ua = GetTempFileNameA(dirA, "tfa", 0, outA);
    char wantA[MAX_PATH]; sprintf(wantA, "%s\\tfa%X.tmp", dirA, ua);
    SCHECK(ua && !strcmp(outA, wantA) && GetFileAttributesA(outA) != INVALID_FILE_ATTRIBUTES);
    SCHECK(DeleteFileA(outA));
    SetLastError(0);
    SCHECK(GetTempFileNameA(dirA, "tfa", 0, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SCHECK(DeleteFileW(out) && DeleteFileW(out2) && DeleteFileW(out3));
    for (int i = 0; i < 3; i++) SCHECK(DeleteFileW(taken[i]));
    SCHECK(RemoveDirectoryW(dir));
    return sfails != fails0;
}

/* a directory symlink is a reparse point, as on Windows (DIRECTORY | REPARSE_POINT, tag IO_REPARSE_TAG_SYMLINK), so
 * recursive deletes do not enter it (bug: it looked like a plain directory; rd /s emptied the target);
 * RemoveDirectory removes the link only, DeleteFile refuses it. A file symlink CreateSymbolicLink made is a reparse point of
 * size 0 (ARCHIVE | REPARSE_POINT), as on Windows; a host's file link stays its target's file (file_path.cpp). */
static int test_dir_symlink(void)
{
    int fails = 0;
#define LCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
    CreateDirectoryA("sl_out", NULL); CreateDirectoryA("sl_tree", NULL);
    HANDLE h = CreateFileA("sl_out\\keep.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(h, "keep", 4, &w, NULL); CloseHandle(h);
    LCHECK(CreateSymbolicLinkA("sl_tree\\lnk", "..\\sl_out", SYMBOLIC_LINK_FLAG_DIRECTORY));
    LCHECK(CreateSymbolicLinkA("sl_tree\\f.lnk", "..\\sl_out\\keep.txt", 0));
    DWORD a = GetFileAttributesA("sl_tree\\lnk");
    LCHECK(a != INVALID_FILE_ATTRIBUTES && (a & 0x410) == 0x410);
    WIN32_FILE_ATTRIBUTE_DATA ad;
    LCHECK(GetFileAttributesExA("sl_tree\\lnk", GetFileExInfoStandard, &ad) && (ad.dwFileAttributes & 0x410) == 0x410);
    LCHECK(GetFileAttributesExA("sl_tree\\f.lnk", GetFileExInfoStandard, &ad) && ad.dwFileAttributes == 0x420 && ad.nFileSizeLow == 0);
    LCHECK((GetFileAttributesA("sl_tree\\lnk\\keep.txt") & 0x410) == 0);   /* through the link: the file */
    WIN32_FIND_DATAA fd; int seen = 0;
    HANDLE f = FindFirstFileA("sl_tree\\*", &fd);
    LCHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, "lnk")) { seen++; LCHECK((fd.dwFileAttributes & 0x410) == 0x410 && fd.dwReserved0 == 0xA000000C); }
            if (!strcmp(fd.cFileName, "f.lnk")) { seen++; LCHECK(fd.dwFileAttributes == 0x420 && fd.dwReserved0 == 0xA000000C && fd.nFileSizeLow == 0); }
        } while (FindNextFileA(f, &fd));
        FindClose(f);
    }
    LCHECK(seen == 2);
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *qdf_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, void *, BOOLEAN);
    qdf_fn qdf = (qdf_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    HANDLE d = CreateFileA("sl_tree", FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    seen = 0;
    if (qdf && d != INVALID_HANDLE_VALUE) {
        static ULONG buf[4096]; IOSB io;
        if (qdf(d, NULL, NULL, NULL, &io, buf, sizeof buf, 37 /* FileIdBothDirectoryInformation */, FALSE, NULL, TRUE) == 0)
            for (BYTE *p = (BYTE *)buf;;) {
                ULONG next = *(ULONG *)p, len = *(ULONG *)(p + 60);
                if (len == 6 && !memcmp(p + 104, L"lnk", 6)) { seen++; LCHECK((*(ULONG *)(p + 56) & 0x410) == 0x410 && *(ULONG *)(p + 64) == 0xA000000C); }
                if (len == 10 && !memcmp(p + 104, L"f.lnk", 10)) { seen++; LCHECK(*(ULONG *)(p + 56) == 0x420 && *(ULONG *)(p + 64) == 0xA000000C && *(LONGLONG *)(p + 40) == 0); }
                if (!next) break;
                p += next;
            }
        CloseHandle(d);
    }
    LCHECK(seen == 2);
    LCHECK(!DeleteFileA("sl_tree\\lnk") && GetLastError() == ERROR_ACCESS_DENIED);
    LCHECK(SetFileAttributesA("sl_out", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY));
    LCHECK(RemoveDirectoryA("sl_tree\\lnk"));   /* the link only, also when its target is read-only */
    SetFileAttributesA("sl_out", FILE_ATTRIBUTE_DIRECTORY);
    LCHECK(GetFileAttributesA("sl_tree\\lnk") == INVALID_FILE_ATTRIBUTES && GetFileAttributesA("sl_out\\keep.txt") != INVALID_FILE_ATTRIBUTES);
    LCHECK(DeleteFileA("sl_tree\\f.lnk") && GetFileAttributesA("sl_out\\keep.txt") != INVALID_FILE_ATTRIBUTES);
    DeleteFileA("sl_out\\keep.txt"); RemoveDirectoryA("sl_out"); RemoveDirectoryA("sl_tree");
#undef LCHECK
    return fails;
}
/* reparse points (topic 263): FILE_FLAG_OPEN_REPARSE_POINT opens a directory or dangling link itself (REPARSE_POINT and
 * IO_REPARSE_TAG_SYMLINK by handle, FSCTL_GET_REPARSE_POINT); a delete or rename through any handle that came through a
 * link acts on the link (bug: DELETE_ON_CLOSE / FileDispositionInfo through a file link deleted its target, through a
 * directory link an empty target directory); FSCTL_SET/DELETE_REPARSE_POINT make and unmake links (junctions). Every
 * step checks that the link targets survive. */
static int rp_get(HANDLE h, BYTE *b, DWORD n, DWORD *got)
{
    *got = 0xdead;
    return DeviceIoControl(h, 0x900A8 /* FSCTL_GET_REPARSE_POINT */, NULL, 0, b, n, got, NULL);
}
static DWORD rp_mount(BYTE *b, const WCHAR *nt, ULONG tag, ULONG flags)   /* a REPARSE_DATA_BUFFER, substitute name only */
{
    DWORD fixed = tag == 0xA0000003 ? 8 : 12, l = (DWORD)wcslen(nt) * 2;
    memset(b, 0, 8 + fixed + l + 2);
    *(ULONG *)b = tag; *(USHORT *)(b + 4) = (USHORT)(fixed + l);
    *(USHORT *)(b + 8) = 0; *(USHORT *)(b + 10) = (USHORT)l; *(USHORT *)(b + 12) = (USHORT)l; *(USHORT *)(b + 14) = 0;
    if (tag != 0xA0000003) *(ULONG *)(b + 16) = flags;
    memcpy(b + 8 + fixed, nt, l);
    return 8 + fixed + l;
}
static int test_reparse_points(void)
{
    int fails = 0;
#define RPCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
    CreateDirectoryA("rp_out", NULL); CreateDirectoryA("rp_out\\sub", NULL); CreateDirectoryA("rp_empty", NULL); CreateDirectoryA("rp_tree", NULL);
    HANDLE h = CreateFileA("rp_out\\keep.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(h, "keep", 4, &w, NULL); CloseHandle(h);
    h = CreateFileA("rp_out\\sub\\deep.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
#define KEPT() (GetFileAttributesA("rp_out\\keep.txt") == FILE_ATTRIBUTE_ARCHIVE && GetFileAttributesA("rp_out\\sub\\deep.txt") != INVALID_FILE_ATTRIBUTES && GetFileAttributesA("rp_empty") == FILE_ATTRIBUTE_DIRECTORY)
    WCHAR out_full[MAX_PATH]; GetFullPathNameW(L"rp_out", MAX_PATH, out_full, NULL);

    /* CreateSymbolicLink: unknown flags fail and make nothing; ALLOW_UNPRIVILEGED_CREATE is accepted */
    SetLastError(0xdeadbeef);
    RPCHECK(!CreateSymbolicLinkA("rp_tree\\bad", "..\\rp_out", 4) && GetLastError() == ERROR_INVALID_PARAMETER && GetFileAttributesA("rp_tree\\bad") == INVALID_FILE_ATTRIBUTES);
    RPCHECK(!CreateSymbolicLinkA("rp_tree\\bad", "", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    RPCHECK(CreateSymbolicLinkA("rp_tree\\dlnk", "..\\rp_out", SYMBOLIC_LINK_FLAG_DIRECTORY | 2 /* ALLOW_UNPRIVILEGED_CREATE */));
    RPCHECK(CreateSymbolicLinkW(L"rp_tree\\abs", out_full, SYMBOLIC_LINK_FLAG_DIRECTORY));
    RPCHECK(CreateSymbolicLinkA("rp_tree\\dang", "..\\nowhere", 0));
    RPCHECK(CreateSymbolicLinkA("rp_tree\\flnk", "..\\rp_out\\keep.txt", 0));
    RPCHECK(CreateSymbolicLinkA("rp_tree\\flnk2", "..\\rp_out\\keep.txt", 0));
    RPCHECK(CreateSymbolicLinkA("rp_tree\\elnk", "..\\rp_empty", SYMBOLIC_LINK_FLAG_DIRECTORY));
    SetLastError(0xdeadbeef);
    RPCHECK(!CreateSymbolicLinkA("rp_tree\\dlnk", "..\\rp_out", SYMBOLIC_LINK_FLAG_DIRECTORY) && GetLastError() == ERROR_ALREADY_EXISTS);

    /* a dangling link: a reparse point of size 0, listed; a followed open finds nothing */
    WIN32_FILE_ATTRIBUTE_DATA ad;
    RPCHECK(GetFileAttributesA("rp_tree\\dang") == 0x420);
    RPCHECK(GetFileAttributesExA("rp_tree\\dang", GetFileExInfoStandard, &ad) && ad.dwFileAttributes == 0x420 && !ad.nFileSizeLow && !ad.nFileSizeHigh);
    WIN32_FIND_DATAA fd;
    h = FindFirstFileA("rp_tree\\dang", &fd);
    RPCHECK(h != INVALID_HANDLE_VALUE && fd.dwFileAttributes == 0x420 && fd.dwReserved0 == 0xA000000C && !fd.nFileSizeLow);
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    SetLastError(0xdeadbeef);
    RPCHECK(CreateFileA("rp_tree\\dang", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* FILE_FLAG_OPEN_REPARSE_POINT: a directory link is a directory (BACKUP_SEMANTICS), never created or overwritten */
    SetLastError(0xdeadbeef);
    RPCHECK(CreateFileA("rp_tree\\dlnk", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    RPCHECK(CreateFileA("rp_tree\\dlnk", GENERIC_READ, 7, NULL, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS);
    SetLastError(0xdeadbeef);
    RPCHECK(CreateFileA("rp_tree\\dlnk", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    h = CreateFileA("rp_tree\\dlnk", FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    FILE_ATTRIBUTE_TAG_INFO ti; BY_HANDLE_FILE_INFORMATION bi; FILE_STANDARD_INFO si; BYTE rp[600]; DWORD got;
    if (h != INVALID_HANDLE_VALUE) {
        RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.FileAttributes == 0x410 && ti.ReparseTag == 0xA000000C);
        SetLastError(0xdeadbeef);
        RPCHECK(!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti - 1) && GetLastError() == ERROR_BAD_LENGTH);
        RPCHECK(GetFileInformationByHandle(h, &bi) && bi.dwFileAttributes == 0x410 && !bi.nFileSizeLow && !bi.nFileSizeHigh);
        RPCHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.Directory && !si.EndOfFile.QuadPart);
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, NULL, 0, &got) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, rp, 7, &got) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, rp, 27, &got) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);   /* under sizeof(REPARSE_GUID_DATA_BUFFER) (Win11) */
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, rp, 28, &got) && GetLastError() == ERROR_MORE_DATA && got == 28 && *(ULONG *)rp == 0xA000000C);
        RPCHECK(rp_get(h, rp, sizeof rp, &got) && got == 20 + 2 * 2 * 9 && *(ULONG *)rp == 0xA000000C && *(USHORT *)(rp + 4) == got - 8 &&
                *(ULONG *)(rp + 16) == 1 /* SYMLINK_FLAG_RELATIVE */ && *(USHORT *)(rp + 10) == 18 && *(USHORT *)(rp + 14) == 18 &&
                !memcmp(rp + 20 + *(USHORT *)(rp + 8), L"..\\rp_out", 18) && !memcmp(rp + 20 + *(USHORT *)(rp + 12), L"..\\rp_out", 18));
        typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
        typedef LONG (WINAPI *qdf_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, void *, BOOLEAN);
        qdf_fn qdf = (qdf_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
        static ULONG lbuf[1024]; IOSB io; int n = 0;   /* the link as a directory: empty, never the target's entries */
        if (qdf && qdf(h, NULL, NULL, NULL, &io, lbuf, sizeof lbuf, 12 /* FileNamesInformation */, FALSE, NULL, TRUE) == 0)
            for (BYTE *p = (BYTE *)lbuf;; p += *(ULONG *)p) { n++; RPCHECK(*(ULONG *)(p + 8) <= 4 && *(WCHAR *)(p + 12) == L'.'); if (!*(ULONG *)p) break; }
        RPCHECK(n == 2);
        /* a warning (BUFFER_OVERFLOW) completes the request: its event is set (bug: only on success) */
        typedef LONG (WINAPI *fsc_fn)(HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
        fsc_fn fsc = (fsc_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtFsControlFile");
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        RPCHECK(fsc && fsc(h, ev, NULL, NULL, &io, 0x900A8, NULL, 0, rp, 28) == (LONG)0x80000005 && io.Information == 28 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        CloseHandle(ev);
        CloseHandle(h);
    }
    /* the absolute one: the Windows path, substitute name an NT path */
    h = CreateFileA("rp_tree\\abs", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        WCHAR pn[MAX_PATH] = { 0 }, sn[MAX_PATH] = { 0 }, want[MAX_PATH + 4];
        RPCHECK(rp_get(h, rp, sizeof rp, &got) && *(ULONG *)(rp + 16) == 0);
        memcpy(pn, rp + 20 + *(USHORT *)(rp + 12), *(USHORT *)(rp + 14)); memcpy(sn, rp + 20 + *(USHORT *)(rp + 8), *(USHORT *)(rp + 10));
        swprintf(want, MAX_PATH + 4, L"\\??\\%ls", out_full);
        RPCHECK(!lstrcmpiW(pn, out_full) && !lstrcmpiW(sn, want));
        WCHAR fin[MAX_PATH]; DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);   /* the link's own name */
        RPCHECK(fl > 4 && fl < MAX_PATH && !lstrcmpiW(fin + fl - 4, L"\\abs"));
        CloseHandle(h);
    }
    /* followed opens: the target, no reparse point (and its final path is the target's) */
    h = CreateFileA("rp_tree\\dlnk", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.FileAttributes == 0x10 && ti.ReparseTag == 0);
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, rp, sizeof rp, &got) && GetLastError() == 4390 /* ERROR_NOT_A_REPARSE_POINT */);
        WCHAR fin[MAX_PATH]; DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
        RPCHECK(fl > 6 && !lstrcmpiW(fin + fl - 6, L"rp_out"));
        CloseHandle(h);
    }
    h = CreateFileA("rp_tree\\dang", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.FileAttributes == 0x420 && ti.ReparseTag == 0xA000000C);
        RPCHECK(rp_get(h, rp, sizeof rp, &got) && !memcmp(rp + 20 + *(USHORT *)(rp + 12), L"..\\nowhere", 20));
        CloseHandle(h);
    }
    /* a file link CreateSymbolicLink made opens as itself with FILE_FLAG_OPEN_REPARSE_POINT, as on Windows; followed, it
     * is its file */
    h = CreateFileA("rp_tree\\flnk", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.FileAttributes == 0x420 && ti.ReparseTag == 0xA000000C);
        RPCHECK(rp_get(h, rp, sizeof rp, &got) && *(ULONG *)(rp + 16) == 1 && !memcmp(rp + 20 + *(USHORT *)(rp + 12), L"..\\rp_out\\keep.txt", 36));
        CloseHandle(h);
    }
    h = CreateFileA("rp_tree\\flnk", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        char b4[8] = { 0 }; DWORD r;
        RPCHECK(ReadFile(h, b4, 8, &r, NULL) && r == 4 && !memcmp(b4, "keep", 4));
        SetLastError(0xdeadbeef);
        RPCHECK(!rp_get(h, rp, sizeof rp, &got) && GetLastError() == 4390);
        CloseHandle(h);
    }

    /* deletes through handles remove the link, never the target (bug: the target went) */
    h = CreateFileA("rp_tree\\flnk", GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    RPCHECK(GetFileAttributesA("rp_tree\\flnk") == INVALID_FILE_ATTRIBUTES && KEPT());
    h = CreateFileA("rp_tree\\elnk", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);   /* followed: the empty target */
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO di = { TRUE };
        RPCHECK(SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di));
        RPCHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.DeletePending);
        CloseHandle(h);
    }
    RPCHECK(GetFileAttributesA("rp_tree\\elnk") == INVALID_FILE_ATTRIBUTES && KEPT());
    RPCHECK(CreateSymbolicLinkA("rp_tree\\elnk", "..\\rp_empty", SYMBOLIC_LINK_FLAG_DIRECTORY));
    h = CreateFileA("rp_tree\\elnk", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {   /* POSIX semantics: the link goes at once */
        FILE_DISPOSITION_INFO_EX dx = { 1 | 2 /* DELETE | POSIX_SEMANTICS */ };
        RPCHECK(SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx));
        RPCHECK(GetFileAttributesA("rp_tree\\elnk") == INVALID_FILE_ATTRIBUTES);
        CloseHandle(h);
    }
    RPCHECK(KEPT());
    h = CreateFileA("rp_tree\\dlnk", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    RPCHECK(GetFileAttributesA("rp_tree\\dlnk") == INVALID_FILE_ATTRIBUTES && KEPT());
    h = CreateFileA("rp_tree\\dang", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    RPCHECK(GetFileAttributesA("rp_tree\\dang") == INVALID_FILE_ATTRIBUTES);

    /* ReOpenFile and a child's inherited handle keep the link: their deletes remove it, never the target (bug: the
     * new handle forgot the link and DELETE_ON_CLOSE deleted keep.txt); a link opened as itself has no data to reopen */
    RPCHECK(CreateSymbolicLinkA("rp_tree\\rlnk", "..\\rp_out\\keep.txt", 0));
    h = CreateFileA("rp_tree\\rlnk", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        HANDLE r = ReOpenFile(h, GENERIC_READ | DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE);
        RPCHECK(r != INVALID_HANDLE_VALUE);
        CloseHandle(r); CloseHandle(h);
    }
    RPCHECK(GetFileAttributesA("rp_tree\\rlnk") == INVALID_FILE_ATTRIBUTES && KEPT());
    RPCHECK(CreateSymbolicLinkA("rp_tree\\rlnk", "..\\rp_out\\keep.txt", 0));
    SECURITY_ATTRIBUTES isa = { sizeof isa, NULL, TRUE };
    h = CreateFileA("rp_tree\\rlnk", GENERIC_READ | DELETE, 7, &isa, OPEN_EXISTING, 0, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        char self[MAX_PATH], cmd[2 * MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" share-dispose %llu", self, (unsigned long long)(ULONG_PTR)h);
        STARTUPINFOA csi = { sizeof csi }; PROCESS_INFORMATION pi;
        RPCHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &csi, &pi) && finish_child(&pi, 30000) == 0);
        CloseHandle(h);
    }
    RPCHECK(GetFileAttributesA("rp_tree\\rlnk") == INVALID_FILE_ATTRIBUTES && KEPT());
    RPCHECK(CreateSymbolicLinkA("rp_tree\\dang", "..\\nowhere", 0));
    h = CreateFileA("rp_tree\\dang", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        RPCHECK(ReOpenFile(h, GENERIC_READ | DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE) == INVALID_HANDLE_VALUE && GetLastError() == 4392 /* ERROR_INVALID_REPARSE_DATA */);
        CloseHandle(h);
    }
    RPCHECK(DeleteFileA("rp_tree\\dang"));

    /* renames through a handle and MoveFile move the link */
    h = CreateFileA("rp_tree\\flnk2", DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
    RPCHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        struct { FILE_RENAME_INFO ri; WCHAR more[32]; } rn = { 0 };
        rn.ri.FileNameLength = (DWORD)wcslen(L"rp_tree\\flnk3") * 2; memcpy(rn.ri.FileName, L"rp_tree\\flnk3", rn.ri.FileNameLength);
        RPCHECK(SetFileInformationByHandle(h, FileRenameInfo, &rn, sizeof rn));
        CloseHandle(h);
    }
    RPCHECK(GetFileAttributesA("rp_tree\\flnk2") == INVALID_FILE_ATTRIBUTES && GetFileAttributesExA("rp_tree\\flnk3", GetFileExInfoStandard, &ad) && ad.dwFileAttributes == 0x420 && KEPT());
    RPCHECK(MoveFileA("rp_tree\\abs", "rp_tree\\abs2") && GetFileAttributesA("rp_tree\\abs2") == 0x410 && KEPT());

    /* FSCTL_SET_REPARSE_POINT: a junction on an empty directory, a relative symlink on an empty file */
    WCHAR nt[MAX_PATH + 8]; swprintf(nt, MAX_PATH + 8, L"\\??\\%ls", out_full);
    CreateDirectoryA("rp_tree\\junc", NULL);
    CreateDirectoryA("rp_tree\\full", NULL); h = CreateFileA("rp_tree\\full\\x", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
    h = CreateFileA("rp_tree\\sf", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
    h = CreateFileA("rp_tree\\full", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD len = rp_mount(rp, nt, 0xA0000003, 0);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL) && GetLastError() == ERROR_DIR_NOT_EMPTY);
    CloseHandle(h);
    h = CreateFileA("rp_tree\\sf", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL) && GetLastError() == ERROR_DIRECTORY);   /* a junction needs a directory */
    len = rp_mount(rp, L"..\\rp_out\\keep.txt", 0xA000000C, 1);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, rp, len - 2, NULL, 0, &got, NULL) && GetLastError() == 4392 /* ERROR_INVALID_REPARSE_DATA */);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, rp, 4, NULL, 0, &got, NULL) && GetLastError() == 4392);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, NULL, 0, NULL, 0, &got, NULL) && GetLastError() == 4392);
    *(ULONG *)rp = 0;
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL) && GetLastError() == 4393 /* ERROR_REPARSE_TAG_INVALID */);
    *(ULONG *)rp = 0xA000000C;
    RPCHECK(DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL));
    RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.ReparseTag == 0xA000000C);   /* the handle is the link now */
    CloseHandle(h);
    RPCHECK(GetFileAttributesExA("rp_tree\\sf", GetFileExInfoStandard, &ad) && !ad.nFileSizeLow && ad.dwFileAttributes == 0x420);   /* a symlink, as made */
    h = CreateFileA("rp_tree\\junc", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    len = rp_mount(rp, L"rp_out", 0xA0000003, 0);   /* Win11 26100 NTFS accepts non-NT junction target on SET; open fails */
    RPCHECK(DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL));
    RPCHECK(GetFileAttributesA("rp_tree\\junc\\keep.txt") == INVALID_FILE_ATTRIBUTES);
    len = rp_mount(rp, nt, 0xA0000003, 0);
    RPCHECK(DeviceIoControl(h, 0x900A4, rp, len, NULL, 0, &got, NULL));
    RPCHECK(GetFileAttributesA("rp_tree\\junc") == 0x410 && GetFileAttributesA("rp_tree\\junc\\keep.txt") == FILE_ATTRIBUTE_ARCHIVE);
    /* FSCTL_DELETE_REPARSE_POINT: the junction becomes an empty directory again */
    BYTE del[8] = { 0 }; *(ULONG *)del = 0x80000017;   /* IO_REPARSE_TAG_WOF: not this one's */
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900AC, del, 8, NULL, 0, &got, NULL) && GetLastError() == 4394 /* ERROR_REPARSE_TAG_MISMATCH */);
    *(ULONG *)del = 0xA0000003; *(USHORT *)(del + 4) = 4;
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900AC, del, 8, NULL, 0, &got, NULL) && GetLastError() == 4392);
    *(USHORT *)(del + 4) = 0;
    RPCHECK(DeviceIoControl(h, 0x900AC, del, 8, NULL, 0, &got, NULL));
    RPCHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && ti.FileAttributes == 0x10 && ti.ReparseTag == 0);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900AC, del, 8, NULL, 0, &got, NULL) && GetLastError() == 4390);   /* no longer one */
    CloseHandle(h);
    RPCHECK(GetFileAttributesA("rp_tree\\junc") == FILE_ATTRIBUTE_DIRECTORY && GetFileAttributesA("rp_tree\\junc\\keep.txt") == INVALID_FILE_ATTRIBUTES && KEPT());
    /* the reparse FSCTLs on a pipe: ERROR_INVALID_FUNCTION; on a closed handle: ERROR_INVALID_HANDLE */
    HANDLE pr, pw; CreatePipe(&pr, &pw, NULL, 0);
    SetLastError(0xdeadbeef);
    RPCHECK(!rp_get(pr, rp, sizeof rp, &got) && GetLastError() == ERROR_INVALID_FUNCTION);
    CloseHandle(pr); CloseHandle(pw);
    SetLastError(0xdeadbeef);
    RPCHECK(!rp_get(pr, rp, sizeof rp, &got) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
    h = CreateFileA("rp_tree\\abs2", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    SetLastError(0xdeadbeef);   /* a bad output or input buffer: ERROR_NOACCESS, never a crash */
    RPCHECK(!rp_get(h, (BYTE *)(ULONG_PTR)0x10, 64, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    RPCHECK(!DeviceIoControl(h, 0x900AC, (void *)(ULONG_PTR)0x10, 8, NULL, 0, &got, NULL) && GetLastError() == ERROR_NOACCESS);
    CloseHandle(h);

    RPCHECK(RemoveDirectoryA("rp_tree\\abs2") && DeleteFileA("rp_tree\\flnk3") && DeleteFileA("rp_tree\\sf") && KEPT());
    DeleteFileA("rp_tree\\full\\x"); RemoveDirectoryA("rp_tree\\full"); RemoveDirectoryA("rp_tree\\junc"); RemoveDirectoryA("rp_tree");
    DeleteFileA("rp_out\\sub\\deep.txt"); RemoveDirectoryA("rp_out\\sub"); DeleteFileA("rp_out\\keep.txt"); RemoveDirectoryA("rp_out"); RemoveDirectoryA("rp_empty");
#undef KEPT
#undef RPCHECK
    return fails;
}
/* a drive root is never a reparse point and never deleted, also when the prefix's dosdevices link makes the drive
 * (bug: D:\ reported 0x410 and RemoveDirectory("D:\\") unlinked the drive's link); the user profile links of a
 * Wine-made prefix (users\<user>\Documents -> $HOME/Documents, Lutris' users\<login> -> steamuser) are plain folders
 * as on Windows, links deeper down stay reparse points */
static int test_prefix_links(void)
{
    int fails = 0;
#define PCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
    char pfx[MAX_PATH], link[MAX_PATH + 32], root[4] = "?:\\", tgt[MAX_PATH];
    DWORD drives = GetLogicalDrives(), a;
    char letter = 0;
    for (char l = 'Q'; l <= 'Y' && !letter; l++) if (!(drives & (1u << (l - 'A')))) letter = l;
    PCHECK(GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx) && letter);
    CreateDirectoryA("pl_drive", NULL); CreateDirectoryA("pl_drive\\sub", NULL);
    GetFullPathNameA("pl_drive", sizeof tgt, tgt, NULL);
    for (char *c = pfx; *c; c++) if (*c == '/') *c = '\\';
    snprintf(link, sizeof link, "Z:%s\\dosdevices\\%c:", pfx, letter + 32);
    root[0] = letter;
    if (letter && pfx[0] && CreateSymbolicLinkA(link, tgt, SYMBOLIC_LINK_FLAG_DIRECTORY)) {
        a = GetFileAttributesA(root);
        PCHECK(a != INVALID_FILE_ATTRIBUTES && (a & 0x410) == 0x10);
        WIN32_FILE_ATTRIBUTE_DATA ad;
        PCHECK(GetFileAttributesExA(root, GetFileExInfoStandard, &ad) && (ad.dwFileAttributes & 0x410) == 0x10);
        char p2[16]; snprintf(p2, sizeof p2, "\\\\?\\%c:\\", letter);
        PCHECK((GetFileAttributesA(p2) & 0x410) == 0x10);
        SetLastError(0);
        PCHECK(!RemoveDirectoryA(root) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        PCHECK(!RemoveDirectoryA(p2) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        PCHECK(!DeleteFileA(root) && GetLastError() == ERROR_ACCESS_DENIED);
        PCHECK(GetFileAttributesA(link) != INVALID_FILE_ATTRIBUTES);   /* the drive's link stays */
        WIN32_FIND_DATAA fd; char pat[8]; snprintf(pat, sizeof pat, "%c:\\*", letter); int seen = 0;
        HANDLE f = FindFirstFileA(pat, &fd);
        if (f != INVALID_HANDLE_VALUE) { do seen += !strcmp(fd.cFileName, "sub") && (fd.dwFileAttributes & 0x410) == 0x10; while (FindNextFileA(f, &fd)); FindClose(f); }
        PCHECK(seen == 1);
        /* by handle too, with the drive's folder empty (review 263 R1: the handle's prefix link went) */
        RemoveDirectoryA("pl_drive\\sub");
        HANDLE h = CreateFileA(root, GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        PCHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            FILE_DISPOSITION_INFO_EX dx = { 3 };   /* DELETE | POSIX_SEMANTICS: at once */
            SetLastError(0);
            PCHECK(!SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx) && GetLastError() == ERROR_ACCESS_DENIED);
            BYTE rb[64] = { 0 }; DWORD got;   /* a junction to C:\ */
            static const WCHAR nt[] = L"\\??\\C:\\";
            *(ULONG *)rb = 0xA0000003; *(USHORT *)(rb + 4) = (USHORT)(8 + sizeof nt); *(USHORT *)(rb + 10) = (USHORT)(sizeof nt - 2);
            *(USHORT *)(rb + 12) = (USHORT)sizeof nt;
            memcpy(rb + 16, nt, sizeof nt);
            SetLastError(0);
            PCHECK(!DeviceIoControl(h, 0x900A4, rb, 16 + sizeof nt, NULL, 0, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
            FILE_DISPOSITION_INFO di = { TRUE };   /* on close: refused there, silently */
            SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di);
            CloseHandle(h);
        }
        PCHECK(GetFileAttributesA(link) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA("pl_drive") == FILE_ATTRIBUTE_DIRECTORY);
        PCHECK(RemoveDirectoryA(link));   /* through Z: the host's dosdevices entry is a link like any other */
    } else PCHECK(!"drive link");
    RemoveDirectoryA("pl_drive\\sub"); RemoveDirectoryA("pl_drive");
    SetLastError(0);
    PCHECK(!RemoveDirectoryA("C:\\") && GetLastError() == ERROR_ACCESS_DENIED);
    PCHECK(!RemoveDirectoryA("Z:\\") && GetLastError() == ERROR_ACCESS_DENIED);

    CreateDirectoryA("pl_home", NULL); CreateDirectoryA("pl_home\\deep", NULL);
    GetFullPathNameA("pl_home", sizeof tgt, tgt, NULL);
    CreateDirectoryA("C:\\users\\pl_user", NULL);
    PCHECK(CreateSymbolicLinkA("C:\\users\\pl_user\\Documents", tgt, SYMBOLIC_LINK_FLAG_DIRECTORY));
    PCHECK(CreateSymbolicLinkA("C:\\users\\pl_login", "pl_user", SYMBOLIC_LINK_FLAG_DIRECTORY));
    PCHECK(CreateSymbolicLinkA("C:\\users\\pl_user\\Documents\\deep_lnk", "deep", SYMBOLIC_LINK_FLAG_DIRECTORY));
    PCHECK(GetFileAttributesA("C:\\users\\pl_user\\Documents") == FILE_ATTRIBUTE_DIRECTORY);
    PCHECK(GetFileAttributesA("C:\\users\\pl_login") == FILE_ATTRIBUTE_DIRECTORY);
    PCHECK(GetFileAttributesA("C:\\users\\pl_login\\Documents") == FILE_ATTRIBUTE_DIRECTORY);
    PCHECK((GetFileAttributesA("C:\\users\\pl_user\\Documents\\deep_lnk") & 0x410) == 0x410);
    WIN32_FIND_DATAA fd; int seen = 0;
    HANDLE f = FindFirstFileA("C:\\users\\pl_user\\*", &fd);
    if (f != INVALID_HANDLE_VALUE) { do seen += !strcmp(fd.cFileName, "Documents") && fd.dwFileAttributes == FILE_ATTRIBUTE_DIRECTORY && !fd.dwReserved0; while (FindNextFileA(f, &fd)); FindClose(f); }
    PCHECK(seen == 1);
    /* a prefix folder's handle acts on its prefix link, never the host folder behind it (bug: FSCTL_SET_REPARSE_POINT
     * replaced the empty host folder with a link, a delete by handle removed it) */
    CreateDirectoryA("pl_videos", NULL);
    char vid[MAX_PATH]; GetFullPathNameA("pl_videos", sizeof vid, vid, NULL);
    PCHECK(CreateSymbolicLinkA("C:\\users\\pl_user\\Videos", vid, SYMBOLIC_LINK_FLAG_DIRECTORY));
    HANDLE v = CreateFileA("C:\\users\\pl_user\\Videos", GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    PCHECK(v != INVALID_HANDLE_VALUE);
    if (v != INVALID_HANDLE_VALUE) {
        WCHAR nt[MAX_PATH + 8]; swprintf(nt, MAX_PATH + 8, L"\\??\\%hs", tgt);
        BYTE rb[600]; DWORD l = (DWORD)wcslen(nt) * 2, got;   /* a junction to pl_home */
        memset(rb, 0, sizeof rb);
        *(ULONG *)rb = 0xA0000003; *(USHORT *)(rb + 4) = (USHORT)(8 + l + 2); *(USHORT *)(rb + 10) = (USHORT)l; *(USHORT *)(rb + 12) = (USHORT)(l + 2);
        memcpy(rb + 16, nt, l);
        PCHECK(DeviceIoControl(v, 0x900A4, rb, 16 + l + 2, NULL, 0, &got, NULL));
        PCHECK(GetFileAttributesA("pl_videos") == FILE_ATTRIBUTE_DIRECTORY);
        PCHECK(GetFileAttributesA("C:\\users\\pl_user\\Videos\\deep") == FILE_ATTRIBUTE_DIRECTORY);
        CloseHandle(v);
    }
    v = CreateFileA("C:\\users\\pl_user\\Videos", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);   /* now pl_home: not empty */
    if (v != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO di = { TRUE };
        SetLastError(0xdeadbeef);
        PCHECK(!SetFileInformationByHandle(v, FileDispositionInfo, &di, sizeof di) && GetLastError() == ERROR_DIR_NOT_EMPTY);
        CloseHandle(v);
    } else PCHECK(!"reopen Videos");
    PCHECK(RemoveDirectoryA("C:\\users\\pl_user\\Videos"));
    PCHECK(CreateSymbolicLinkA("C:\\users\\pl_user\\Videos", vid, SYMBOLIC_LINK_FLAG_DIRECTORY));
    v = CreateFileA("C:\\users\\pl_user\\Videos", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (v != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO di = { TRUE };
        PCHECK(SetFileInformationByHandle(v, FileDispositionInfo, &di, sizeof di));
        CloseHandle(v);
    } else PCHECK(!"open Videos");
    PCHECK(GetFileAttributesA("C:\\users\\pl_user\\Videos") == INVALID_FILE_ATTRIBUTES && GetFileAttributesA("pl_videos") == FILE_ATTRIBUTE_DIRECTORY);
    RemoveDirectoryA("C:\\users\\pl_user\\Videos"); RemoveDirectoryA("pl_videos");
    RemoveDirectoryA("C:\\users\\pl_user\\Documents\\deep_lnk"); RemoveDirectoryA("C:\\users\\pl_login");
    RemoveDirectoryA("C:\\users\\pl_user\\Documents"); RemoveDirectoryA("C:\\users\\pl_user");
    PCHECK(GetFileAttributesA("pl_home\\deep") != INVALID_FILE_ATTRIBUTES);
    RemoveDirectoryA("pl_home\\deep"); RemoveDirectoryA("pl_home");
#undef PCHECK
    return fails;
}
/* C:\windows\syswow64 (the prefix's link to SysWOW64, Wine's name that winetricks tests for) is not a second
 * entry: listings show SysWOW64 once (bug: twice); paths through either name reach the same directory */
static int test_syswow64_alias(void)
{
    int fails = 0;
#define ACHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
    WIN32_FIND_DATAA fd; int n = 0, exact = 0;
    HANDLE f = FindFirstFileA("C:\\windows\\*", &fd);
    ACHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        do if (!_stricmp(fd.cFileName, "syswow64")) { n++; exact += !strcmp(fd.cFileName, "SysWOW64"); } while (FindNextFileA(f, &fd));
        FindClose(f);
    }
    ACHECK(n == 1 && exact == 1);
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *qdf_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, void *, BOOLEAN);
    qdf_fn qdf = (qdf_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    HANDLE d = CreateFileA("C:\\windows", FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    ACHECK(qdf && d != INVALID_HANDLE_VALUE);
    n = 0;
    if (qdf && d != INVALID_HANDLE_VALUE) {
        static ULONG buf[16384]; IOSB io; BOOLEAN first = TRUE;
        while (qdf(d, NULL, NULL, NULL, &io, buf, sizeof buf, 12 /* FileNamesInformation */, FALSE, NULL, first) == 0) {
            first = FALSE;
            for (BYTE *p = (BYTE *)buf;;) {
                ULONG next = *(ULONG *)p, len = *(ULONG *)(p + 8);
                if (len == 16 && !_wcsnicmp((WCHAR *)(p + 12), L"syswow64", 8)) n++;
                if (!next) break;
                p += next;
            }
        }
        CloseHandle(d);
    }
    ACHECK(n == 1);
    DWORD a = GetFileAttributesA("C:\\windows\\syswow64");
    ACHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY));
    HANDLE h = CreateFileA("C:\\windows\\syswow64\\tt_alias.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    ACHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    ACHECK(GetFileAttributesA("C:\\windows\\SysWOW64\\tt_alias.txt") != INVALID_FILE_ATTRIBUTES);
    ACHECK(DeleteFileA("C:\\windows\\SysWOW64\\tt_alias.txt"));
#undef ACHECK
    return fails;
}
/* one creation time through every API, fixed at create (bug: GetFileTime & co. gave the inode change time,
 * which SetFileAttributes (user.DOSATTRIB xattr) and renames move, NtQueryInformationFile the write time);
 * FileBasicInfo.ChangeTime is the change time (bug: the write time) */
typedef LONG (WINAPI *nqif_t)(HANDLE, void *, void *, ULONG, int);
static ULONGLONG ft64(FILETIME f) { return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static int test_creation_time(void)
{
    int f0 = rfails;
    nqif_t nqif = (nqif_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationFile");
    DeleteFileA("ctime_a.bin"); DeleteFileA("ctime_b.bin");
    HANDLE h = CreateFileA("ctime_a.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE);
    Sleep(30);
    DWORD n; RCHECK(WriteFile(h, "data", 4, &n, NULL)); CloseHandle(h);
    FILETIME c0, a0, w0;
    h = CreateFileA("ctime_a.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(GetFileTime(h, &c0, &a0, &w0) && ft64(c0) && ft64(c0) <= ft64(w0));
    CloseHandle(h);
    Sleep(30);
    RCHECK(SetFileAttributesA("ctime_a.bin", FILE_ATTRIBUTE_HIDDEN));
    RCHECK(MoveFileA("ctime_a.bin", "ctime_b.bin"));
    RCHECK(SetFileAttributesA("ctime_b.bin", FILE_ATTRIBUTE_NORMAL));
    h = CreateFileA("ctime_b.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    FILETIME c, a, w;
    RCHECK(GetFileTime(h, &c, &a, &w) && ft64(c) == ft64(c0) && ft64(w) == ft64(w0));
    BY_HANDLE_FILE_INFORMATION bh;
    RCHECK(GetFileInformationByHandle(h, &bh) && ft64(bh.ftCreationTime) == ft64(c0));
    FILE_BASIC_INFO bi;
    RCHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi) && (ULONGLONG)bi.CreationTime.QuadPart == ft64(c0) &&
           (ULONGLONG)bi.LastWriteTime.QuadPart == ft64(w0) && (ULONGLONG)bi.ChangeTime.QuadPart > ft64(w0));
    struct { LONGLONG c, a, w, chg; ULONG attr, pad; } nb; ULONG_PTR iosb[2];
    RCHECK(nqif && !nqif(h, iosb, &nb, sizeof nb, 4 /* FileBasicInformation */) && (ULONGLONG)nb.c == ft64(c0) &&
           (ULONGLONG)nb.w == ft64(w0) && nb.chg == bi.ChangeTime.QuadPart);
    CloseHandle(h);
    WIN32_FILE_ATTRIBUTE_DATA ad;
    RCHECK(GetFileAttributesExA("ctime_b.bin", GetFileExInfoStandard, &ad) && ft64(ad.ftCreationTime) == ft64(c0));
    WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(L"ctime_b.bin", &fd);
    RCHECK(fh != INVALID_HANDLE_VALUE && ft64(fd.ftCreationTime) == ft64(c0) && ft64(fd.ftLastWriteTime) == ft64(w0));
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    /* failing case: a missing file */
    SetLastError(0);
    RCHECK(!GetFileAttributesExA("ctime_none.bin", GetFileExInfoStandard, &ad) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* the CRT: _stat and _fstat give the same st_ctime, the creation time (bug: _fstat gave the inode change time) */
    struct _stat64 sp, sf;
    int cfd = _open("ctime_b.bin", _O_RDONLY | _O_BINARY);
    RCHECK(cfd >= 0 && !_stat64("ctime_b.bin", &sp) && !_fstat64(cfd, &sf));
    RCHECK(sp.st_ctime == sf.st_ctime && sp.st_mtime == sf.st_mtime && (ULONGLONG)sf.st_ctime == ft64(c0) / 10000000ULL - 11644473600ULL);
    if (cfd >= 0) _close(cfd);
    /* not a file: GetFileInformationByHandle fails with ERROR_INVALID_HANDLE */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    RCHECK(!GetFileInformationByHandle(ev, &bh) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    DeleteFileA("ctime_b.bin");
    /* FindNextFile, NtQueryDirectoryFile and symlinks (Win11 26100: reparse links report their own creation time in FindFirstFile/GetFileAttributesEx) */
    CreateDirectoryA("ctime_d", NULL);
    static const char *names[] = { "ctime_d\\f1.bin", "ctime_d\\f2 sp.bin" };
    FILETIME cr[2], flnk_cr = { 0 }, dl_cr = { 0 };
    for (int i = 0; i < 2; i++) {
        h = CreateFileA(names[i], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        RCHECK(h != INVALID_HANDLE_VALUE && GetFileTime(h, &cr[i], NULL, NULL));
        CloseHandle(h);
    }
    RCHECK(CreateSymbolicLinkA("ctime_d\\flnk", "f1.bin", 0));
    RCHECK(CreateSymbolicLinkA("ctime_dl", "ctime_d", SYMBOLIC_LINK_FLAG_DIRECTORY));
    h = CreateFileA("ctime_d\\flnk", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE && GetFileTime(h, &flnk_cr, NULL, NULL));
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    h = CreateFileA("ctime_dl", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE && GetFileTime(h, &dl_cr, NULL, NULL));
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    Sleep(30);
    for (int i = 0; i < 2; i++) { RCHECK(SetFileAttributesA(names[i], FILE_ATTRIBUTE_HIDDEN)); RCHECK(SetFileAttributesA(names[i], FILE_ATTRIBUTE_NORMAL)); }
    int seen = 0;
    fh = FindFirstFileW(L"ctime_d\\*", &fd);
    RCHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L"f1.bin")) { seen++; RCHECK(ft64(fd.ftCreationTime) == ft64(cr[0])); }
            if (!wcscmp(fd.cFileName, L"flnk")) { seen++; RCHECK(ft64(fd.ftCreationTime) == ft64(flnk_cr)); }
            if (!wcscmp(fd.cFileName, L"f2 sp.bin")) { seen++; RCHECK(ft64(fd.ftCreationTime) == ft64(cr[1])); }
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    RCHECK(seen == 3);
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *qdf_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, void *, BOOLEAN);
    qdf_fn qdf = (qdf_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    HANDLE dh = CreateFileA("ctime_d", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    seen = 0;
    if (qdf && dh != INVALID_HANDLE_VALUE) {
        static ULONG buf[4096]; IOSB io;
        if (qdf(dh, NULL, NULL, NULL, &io, buf, sizeof buf, 3 /* FileBothDirectoryInformation */, FALSE, NULL, TRUE) == 0)
            for (BYTE *p = (BYTE *)buf;;) {
                ULONG next = *(ULONG *)p, len = *(ULONG *)(p + 60);
                LONGLONG ct = *(LONGLONG *)(p + 8);
                if (len == 12 && !memcmp(p + 94, L"f1.bin", 12)) { seen++; RCHECK((ULONGLONG)ct == ft64(cr[0])); }
                if (len == 8 && !memcmp(p + 94, L"flnk", 8)) { seen++; RCHECK((ULONGLONG)ct == ft64(flnk_cr)); }
                if (len == 18 && !memcmp(p + 94, L"f2 sp.bin", 18)) { seen++; RCHECK((ULONGLONG)ct == ft64(cr[1])); }
                if (!next) break;
                p += next;
            }
    }
    RCHECK(seen == 3);
    if (dh != INVALID_HANDLE_VALUE) CloseHandle(dh);
    /* following the directory link gives the target's creation time; GetFileAttributesEx/FindFirstFile give the link's own (Win11 26100) */
    FILETIME dc;
    dh = CreateFileA("ctime_dl", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    RCHECK(dh != INVALID_HANDLE_VALUE && GetFileTime(dh, &dc, NULL, NULL));
    if (dh != INVALID_HANDLE_VALUE) CloseHandle(dh);
    RCHECK(GetFileAttributesExA("ctime_dl", GetFileExInfoStandard, &ad) && ft64(ad.ftCreationTime) == ft64(dl_cr));
    fh = FindFirstFileW(L"ctime_dl", &fd);
    RCHECK(fh != INVALID_HANDLE_VALUE && ft64(fd.ftCreationTime) == ft64(dl_cr));
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    RCHECK(GetFileAttributesExA("ctime_dl\\f2 sp.bin", GetFileExInfoStandard, &ad) && ft64(ad.ftCreationTime) == ft64(cr[1]));
    RemoveDirectoryA("ctime_dl");
    DeleteFileA("ctime_d\\flnk"); DeleteFileA(names[0]); DeleteFileA(names[1]); RemoveDirectoryA("ctime_d");
    return rfails != f0;
}
/* file times the host set out of FILETIME's range (tmpfs stores 64-bit seconds): after 30828 the maximum, before
 * 1601 zero, never negative (bug: past 30828 the FILETIME overflowed to a negative value, which GW2 asserts on). 32-bit programs see what
 * 64-bit ones see (win26100 run20 p35_sweep316 q1440.times.file.7FFFFFFFFFFFFFFF.*, .30827.*, .1901.*, .one_tick.*: x86 = x64, all exact;
 * bug: 2038-01-19 and 1901-12-13 there) */
#define FT_EQ(a, b) ((a) == (b))
static int test_far_times(const char *dir)
{
    int f0 = rfails;
    char p[MAX_PATH];
    typedef LONG (WINAPI *nqif_t2)(HANDLE, void *, void *, ULONG, int);
    nqif_t2 nqif = (nqif_t2)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationFile");
    static const struct { const char *name; ULONGLONG want; } f[] = { { "far", 0x7FFFFFFFFFFFFFFFULL }, { "edge", 0x7FFFFFFFFFFFFFFFULL }, { "old", 0 } };
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "%s\\%s", dir, f[i].name);
        WIN32_FILE_ATTRIBUTE_DATA ad;
        RCHECK(GetFileAttributesExA(p, GetFileExInfoStandard, &ad) && FT_EQ(ft64(ad.ftLastWriteTime), f[i].want));
        WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA(p, &fd);
        RCHECK(fh != INVALID_HANDLE_VALUE && FT_EQ(ft64(fd.ftLastWriteTime), f[i].want));
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
        HANDLE h = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        FILETIME w;
        RCHECK(h != INVALID_HANDLE_VALUE && GetFileTime(h, NULL, NULL, &w) && FT_EQ(ft64(w), f[i].want));
        struct { LONGLONG c, a, w, chg; ULONG attr, pad; } nb; ULONG_PTR iosb[2];
        RCHECK(nqif && !nqif(h, iosb, &nb, sizeof nb, 4 /* FileBasicInformation */) && FT_EQ((ULONGLONG)nb.w, f[i].want));
        SYSTEMTIME st;
        RCHECK(FileTimeToSystemTime(&w, &st) && (f[i].want ? st.wYear == 30828 : st.wYear == 1601));
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    return rfails != f0;
}
/* NT paths: a name is looked up without a listing of all drives and disks (bug: NtCreateFile of "\\??\\C:\\..." made about 100 system
 * calls for one), and drives and links that come and go while the program runs count at once. */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } NTP_US;
typedef struct { ULONG Length; HANDLE RootDirectory; NTP_US *ObjectName; ULONG Attributes; void *sd, *qos; } NTP_OA;
typedef struct { ULONG_PTR Status, Information; } NTP_IO;
static LONG (WINAPI *ntp_open_file)(HANDLE *, ACCESS_MASK, NTP_OA *, NTP_IO *, ULONG, ULONG);
static LONG (WINAPI *ntp_create_file)(HANDLE *, ACCESS_MASK, NTP_OA *, NTP_IO *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static LONG (WINAPI *ntp_query_attr)(NTP_OA *, void *);
static LONG (WINAPI *ntp_query_full)(NTP_OA *, void *);
static LONG (WINAPI *ntp_open_link)(HANDLE *, ACCESS_MASK, NTP_OA *);
static LONG (WINAPI *ntp_create_link)(HANDLE *, ACCESS_MASK, NTP_OA *, NTP_US *);
static LONG (WINAPI *ntp_create_dir)(HANDLE *, ACCESS_MASK, NTP_OA *);
static DWORD (WINAPI *ntp_lists)(void);
static DWORD ntp(int how, const WCHAR *name)   /* 0 NtOpenFile, 1 NtCreateFile, 2, 3 the attributes, 4 the link object */
{
    NTP_US us = { (USHORT)(2 * lstrlenW(name)), (USHORT)(2 * lstrlenW(name)), (WCHAR *)name };
    NTP_OA oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
    NTP_IO io;
    LARGE_INTEGER info[8];
    HANDLE h = NULL;
    LONG st = how == 0 ? ntp_open_file(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, 7, 0x20) :
              how == 1 ? ntp_create_file(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, 0, 7, 1, 0x20, NULL, 0) :
              how == 2 ? ntp_query_attr(&oa, info) : how == 3 ? ntp_query_full(&oa, info) : ntp_open_link(&h, 1, &oa);
    if (h) CloseHandle(h);
    return (DWORD)st;
}
static HANDLE ntp_link(const WCHAR *name, const WCHAR *target)   /* target NULL: a directory */
{
    NTP_US us = { (USHORT)(2 * lstrlenW(name)), (USHORT)(2 * lstrlenW(name)), (WCHAR *)name }, tg = { 0, 0, NULL };
    NTP_OA oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
    HANDLE h = NULL;
    if (target) { tg.Length = tg.MaximumLength = (USHORT)(2 * lstrlenW(target)); tg.Buffer = (WCHAR *)target; }
    LONG st = target ? ntp_create_link(&h, 0xF0001, &oa, &tg) : ntp_create_dir(&h, 0xF000F, &oa);
    if (st || !h) { printf("FAIL %ls: %lx\n", name, st); rfails++; }
    return h;
}
/* argv: files.exe ntpaths-guid MODE FILE TARGET: a process that has not used the GUID in FILE ("\\\\?\\Volume{G}\\...") yet asks for it, in mode
 * "override" with its own HKLM, in mode "denied" (a restricted token) without access to the system's one, in mode "call" inside a registry
 * call, with the key closed to everyone. Returns what failed */
static int ntp_guid_child(const char *mode, const char *file, const char *target)
{
    WCHAR f[300], name[60], out[512], want[64];
    HKEY k;
    HANDLE h;
    int bad = 0;
    *(FARPROC *)&ntp_open_link = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenSymbolicLinkObject");
    swprintf(f, 300, L"%hs", file); swprintf(want, 64, L"%hs", target);
    if (!strcmp(mode, "override") && (RegCreateKeyA(HKEY_CURRENT_USER, "Software\\ntp1440", &k) || RegOverridePredefKey(HKEY_LOCAL_MACHINE, k))) bad |= 1;
    if (!strcmp(mode, "call")) {   /* RegLoadAppKeyW finds its file as CreateFileW does */
        static BYTE old[4096];
        SECURITY_DESCRIPTOR none;
        ACL a;
        HKEY app;
        DWORD n = sizeof old;
        LONG r;
        swprintf(name, 60, L"%.48ls\\h1440", f);
        InitializeAcl(&a, sizeof a, ACL_REVISION); InitializeSecurityDescriptor(&none, 1); SetSecurityDescriptorDacl(&none, TRUE, &a, FALSE);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, READ_CONTROL | WRITE_DAC, &k) ||
            RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old, &n) || RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, &none)) return 1;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, KEY_READ, &app) != ERROR_ACCESS_DENIED) bad |= 2;
        if ((r = RegLoadAppKeyW(name, &app, KEY_READ, 0, 0))) { printf("RegLoadAppKeyW %ls: %ld\n", name, r); bad |= 64; } else RegCloseKey(app);
        if (RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old)) bad |= 1;
        RegCloseKey(k);
        DeleteFileW(name);
        return bad;
    }
    if (strcmp(mode, "plain") && !RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, KEY_READ, &k)) bad |= 2;
    if (!strcmp(mode, "denied")) {   /* the names and the device; the files on it and QueryDosDevice are refused. Windows 26100's rows (sweep182
         * volume.restricted.SID_Everyone_only) come from a thread that impersonates such a token; here a process starts with it */
        DWORD n;
        swprintf(name, 60, L"%.48ls", f);
        h = CreateFileW(name, 0, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) bad |= 16; else CloseHandle(h);
        wcscat(name, L"\\");
        if (!GetVolumePathNamesForVolumeNameW(name, out, 512, &n) || lstrcmpW(out, L"C:\\")) bad |= 32;
        return bad;
    }
    h = CreateFileW(f, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) bad |= 16; else CloseHandle(h);
    swprintf(name, 60, L"\\??\\%.44ls", f + 4);
    if (!QueryDosDeviceW(name + 4, out, 512) || lstrcmpW(out, want)) bad |= 4;
    if (ntp(4, name)) bad |= 8;
    return bad;
}
static void ntp_guid(const char *mode, const WCHAR *file, const char *target)
{
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    SID_AND_ATTRIBUTES only = { NULL, 0 };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    HANDLE t = NULL, r = NULL;
    char exe[MAX_PATH], cmd[900];
    DWORD code = ~0u;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" ntpaths-guid %s %ls %s", exe, mode, file, target);
    if (!strcmp(mode, "denied")) RCHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t) && AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0, &only.Sid) && CreateRestrictedToken(t, 0, 0, NULL, 0, NULL, 1, &only, &r));
    if (r ? CreateProcessAsUserA(r, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) : CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    if (code) { printf("FAIL %s, %ls: %lx (1, 2 the setup, 16 CreateFile, 4 QueryDosDevice, 8 the link, 32 GetVolumePathNamesForVolumeName, 64 RegLoadAppKey)\n", mode, file, code); rfails++; }
    if (only.Sid) FreeSid(only.Sid);
    if (r) CloseHandle(r);
    if (t) CloseHandle(t);
}
static long ntp_reads(void)   /* how many read system calls this thread has made (the process's count had one of another thread in it: 3 against 2) */
{
    char b[512] = "", *p;
    DWORD n = 0;
    HANDLE h = CreateFileW(L"\\\\?\\unix\\proc\\thread-self\\io", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(h, b, sizeof b - 1, &n, NULL);
    CloseHandle(h);
    p = strstr(b, "syscr:");
    RCHECK(p);
    return p ? atol(p + 6) : 0;
}
/* argv: files.exe ntpaths-peer PID: a second process of the prefix that has opened a file, until it is stopped or process PID ends */
static int ntp_peer_child(DWORD pid)
{
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, pid), ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, "ntp1440-peer");
    HANDLE h = CreateFileW(L"C:\\ntp1440\\f", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (!parent || h == INVALID_HANDLE_VALUE || !CloseHandle(h) || !SetEvent(ready)) return 1;
    return (int)WaitForSingleObject(parent, INFINITE);
}
static HANDLE ntp_peer(void)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    char exe[MAX_PATH], cmd[MAX_PATH + 40];
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, "ntp1440-peer");
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" ntpaths-peer %lu", exe, GetCurrentProcessId());
    RCHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    HANDLE w[2] = { ready, pi.hProcess };
    RCHECK(WaitForMultipleObjects(2, w, FALSE, 30000) == WAIT_OBJECT_0);
    CloseHandle(pi.hThread); CloseHandle(ready);
    return pi.hProcess;
}
static int test_nt_paths(void)
{
    static const struct { const char *name; void *to; } fn[] = {
        { "NtOpenFile", &ntp_open_file }, { "NtCreateFile", &ntp_create_file }, { "NtQueryAttributesFile", &ntp_query_attr }, { "NtQueryFullAttributesFile", &ntp_query_full },
        { "NtOpenSymbolicLinkObject", &ntp_open_link }, { "NtCreateSymbolicLinkObject", &ntp_create_link }, { "NtCreateDirectoryObject", &ntp_create_dir } };
    enum { NONAME = 0xC0000034, NOPATH = 0xC000003A, BADTYPE = 0xC0000024, BADNAME = 0xC0000033 };
    WCHAR vol[64], volf[128], out[512];
    for (int i = 0; i < 7; i++) *(FARPROC *)fn[i].to = GetProcAddress(GetModuleHandleA("ntdll.dll"), fn[i].name);
    ntp_lists = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestDriveLists");
    CreateDirectoryA("C:\\ntp1440", NULL);
    CloseHandle(CreateFileA("C:\\ntp1440\\f", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    RCHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 64));
    wsprintfW(volf, L"\\??\\%sntp1440\\f", vol + 4);
    const struct { const WCHAR *name; DWORD st, link; } r[] = {
        { L"\\??\\C:\\ntp1440\\f", 0, 1 }, { L"\\DosDevices\\C:\\ntp1440\\f", 0, 1 }, { L"\\GLOBAL??\\C:\\ntp1440\\f", 0, 1 },
        { L"\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\ntp1440\\f", 0, 1 }, { L"\\Device\\HarddiskVolume1\\ntp1440\\f", 0, 1 }, { volf, 0, 1 },
        { L"\\??\\C:\\ntp1440\\none", NONAME, 1 }, { L"\\??\\C:\\none1440\\f", NOPATH, 1 }, { L"\\SystemRoot\\system32", 0, 1 }, { L"\\??\\Q:\\f", NOPATH, 1 },
        { L"\\??\\none1440", NONAME, 1 }, { L"\\??\\none1440\\f", NOPATH, 1 }, { L"\\Device\\none1440", NONAME, 1 }, { L"\\??\\C:", 1, 0 }, { L"\\??\\PIPE", 1, 0 }, { L"\\GLOBAL??\\C:", 1, 0 },
        { L"\\??\\Q:", 1, NONAME }, { L"\\??", BADTYPE, 1 }, { L"\\Device", BADTYPE, 1 }, { L"\\Device\\", BADNAME, 1 }, { L"\\??\\GLOBALROOT\\Device", BADTYPE, 1 }, { L"\\BaseNamedObjects", BADTYPE, 1 } };
    for (int pass = 0; pass < 2; pass++) {   /* the second one with a link and a directory of the program's own beside the names */
        HANDLE l = pass ? ntp_link(L"\\??\\ntp1440l", L"\\??\\C:\\ntp1440") : NULL, d = pass ? ntp_link(L"\\??\\ntp1440d", NULL) : NULL;
        for (int i = 0; i < (int)(sizeof r / sizeof *r); i++) {
            DWORD before = ntp_lists ? ntp_lists() : 0;
            for (int how = 0; how < 4 && r[i].st != 1; how++) {
                DWORD st = ntp(how, r[i].name);
                if (st != r[i].st) { printf("FAIL %ls, %d, %d: %lx, not %lx\n", r[i].name, pass, how, st, r[i].st); rfails++; }
            }
            if (r[i].link != 1 && ntp(4, r[i].name) != r[i].link) { printf("FAIL link %ls, %d: %lx\n", r[i].name, pass, ntp(4, r[i].name)); rfails++; }
            if (ntp_lists && ntp_lists() != before) { printf("FAIL %ls, %d: %lu listings\n", r[i].name, pass, ntp_lists() - before); rfails++; }
        }
        DWORD before = ntp_lists ? ntp_lists() : 0;
        RCHECK(QueryDosDeviceW(L"c:", out, 512) && !lstrcmpW(out, L"\\Device\\HarddiskVolume1"));
        RCHECK(QueryDosDeviceW(L"nul", out, 512) && !lstrcmpW(out, L"\\Device\\Null"));
        RCHECK(QueryDosDeviceW((volf[48] = 0, volf + 4), out, 512) && !lstrcmpW(out, L"\\Device\\HarddiskVolume1"));
        volf[48] = '\\';
        SetLastError(0);
        RCHECK(!QueryDosDeviceW(L"none1440", out, 512) && GetLastError() == ERROR_FILE_NOT_FOUND);
        RCHECK(ntp_lists && ntp_lists() == before);
        if (l) CloseHandle(l);
        if (d) CloseHandle(d);
    }
    /* the same without the hook: a listing reads the attributes of every disk (1600 reads and more for 100 calls). As soon as the prefix has
     * a second process, each open of a file reads its share record (share.cpp), so one is kept alive here: the numbers do not depend on when
     * the prefix's services start. An NT path reads no more than CreateFileW (k == -1) of the same file, and both no more than that one
     * record for each open and 10 for everything else (3 were counted: the counter's own file) */
    HANDLE peer = ntp_peer();
    long win32 = 0;
    for (int k = -1; k < 3; k++) {
        long before = ntp_reads(), added;
        for (int i = 0; i < 100; i++) {
            if (k < 0) {
                HANDLE h = CreateFileW(L"C:\\ntp1440\\f", FILE_READ_ATTRIBUTES | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
                if (h == INVALID_HANDLE_VALUE || !CloseHandle(h)) rfails++;
            } else if (k < 2 ? ntp(k ? 4 : 0, k ? L"\\??\\C:" : L"\\??\\C:\\ntp1440\\f") : !QueryDosDeviceW(L"C:", out, 512)) rfails++;
        }
        added = ntp_reads() - before;
        if (k < 0) win32 = added;
        if (added >= (k < 1 ? 111 : 100) || (!k && added > win32)) { printf("FAIL %d: 100 calls read %ld times, CreateFileW %ld\n", k, added, win32); rfails++; }
    }
    RCHECK(WaitForSingleObject(peer, 0) == WAIT_TIMEOUT);   /* it was there all the time */
    RCHECK(TerminateProcess(peer, 0) && WaitForSingleObject(peer, 30000) == WAIT_OBJECT_0);
    CloseHandle(peer);
    /* a volume GUID this process did not use yet: the drives are the system's, whatever the program's registry says */
    swprintf(out, 512, L"%lsntp1440\\f", vol);
    for (int i = 0; i < 4; i++) ntp_guid(i == 0 ? "plain" : i == 1 ? "override" : i == 2 ? "denied" : "call", out, "\\Device\\HarddiskVolume1");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\ntp1440");
    /* links of the program's own: a new name, a drive letter without a drive, in a directory, from \DosDevices */
    RCHECK(ntp(0, L"\\??\\ntp1440l\\f") == NOPATH && ntp(0, L"\\??\\Q:\\f") == NOPATH);
    HANDLE a = ntp_link(L"\\??\\ntp1440l", L"\\??\\C:\\ntp1440"), b = ntp_link(L"\\??\\Q:", L"\\Device\\HarddiskVolume1\\ntp1440"), c = ntp_link(L"\\??\\ntp1440d", NULL);
    HANDLE d = ntp_link(L"\\??\\ntp1440d\\l", L"\\??\\ntp1440l");
    for (int how = 0; how < 4; how++) {
        RCHECK(ntp(how, L"\\??\\ntp1440l\\f") == 0);
        RCHECK(ntp(how, L"\\DosDevices\\NTP1440L\\none") == NONAME);
        RCHECK(ntp(how, L"\\??\\Q:\\f") == 0);
        RCHECK(ntp(how, L"\\??\\ntp1440d\\l\\f") == 0);
        RCHECK(ntp(how, L"\\??\\ntp1440d") == BADTYPE);
    }
    RCHECK(ntp(4, L"\\??\\Q:") == 0);
    CloseHandle(d); CloseHandle(c); CloseHandle(b); CloseHandle(a);
    RCHECK(ntp(0, L"\\??\\ntp1440l\\f") == NOPATH && ntp(0, L"\\??\\Q:\\f") == NOPATH && ntp(0, L"\\??\\ntp1440d\\l\\f") == NOPATH && ntp(4, L"\\??\\Q:") == NONAME);
    /* DefineDosDevice (subst) */
    RCHECK(DefineDosDeviceW(0, L"R:", L"C:\\ntp1440"));
    RCHECK(ntp(0, L"\\??\\R:\\f") == 0 && ntp(3, L"\\??\\R:\\none") == NONAME);
    RCHECK(QueryDosDeviceW(L"R:", out, 512) && !lstrcmpW(out, L"\\??\\C:\\ntp1440"));
    RCHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"R:", NULL));
    SetLastError(0);
    RCHECK(ntp(0, L"\\??\\R:\\f") == NOPATH && !QueryDosDeviceW(L"R:", out, 512) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* a drive that is plugged in and taken out: the prefix's link to its directory */
    char *(CDECL *unix_name)(const WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "wine_get_unix_file_name");
    char *u = unix_name ? unix_name(L"C:\\") : NULL, *e = u ? strstr(u, "/drive_c") : NULL;
    RCHECK(e);
    if (e) {
        WCHAR link[600];
        *e = 0;
        swprintf(link, 600, L"\\\\?\\unix%hs\\dosdevices\\s:", u);
        for (WCHAR *c = link; *c; c++) if (*c == '/') *c = '\\';
        RCHECK(!(GetLogicalDrives() & 1 << 18) && ntp(0, L"\\??\\S:\\f") == NOPATH);
        RCHECK(CreateSymbolicLinkW(link, L"..\\drive_c\\ntp1440", 3));
        RCHECK((GetLogicalDrives() & 1 << 18) && GetDriveTypeW(L"S:\\") == DRIVE_FIXED);
        RCHECK(ntp(0, L"\\??\\S:\\f") == 0 && ntp(1, L"\\Device\\HarddiskVolume21\\f") == 0 && ntp(4, L"\\??\\S:") == 0);
        RCHECK(QueryDosDeviceW(L"S:", out, 512) && !lstrcmpW(out, L"\\Device\\HarddiskVolume21"));
        {   /* an entry for A:, a drive that is not there, with the same data */
            BYTE data[64];
            DWORD n = sizeof data;
            HKEY k = NULL;
            RCHECK(GetVolumeNameForVolumeMountPointW(L"S:\\", vol, 64) && !RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k));
            RCHECK(!RegQueryValueExA(k, "\\DosDevices\\S:", NULL, NULL, data, &n) && !RegSetValueExA(k, "\\DosDevices\\A:", 0, REG_BINARY, data, n));
            swprintf(out, 512, L"%lsf", vol);
            ntp_guid("plain", out, "\\Device\\HarddiskVolume21");
            RCHECK(!RegDeleteValueA(k, "\\DosDevices\\A:"));
            RegCloseKey(k);
        }
        RCHECK(MoveFileW(link, L"C:\\ntp1440\\out") && RemoveDirectoryA("C:\\ntp1440\\out"));
        RCHECK(!(GetLogicalDrives() & 1 << 18) && ntp(0, L"\\??\\S:\\f") == NOPATH && ntp(4, L"\\??\\S:") == NONAME && !QueryDosDeviceW(L"S:", out, 512));
    }
    DeleteFileA("C:\\ntp1440\\f"); RemoveDirectoryA("C:\\ntp1440");
    return rfails;
}
/* A disk that takes a write and refuses it at the flush (syncfail.so): the flush says so. Bug: success, the data lost. */
static int test_sync_fail(void)
{
    static const struct { const char *name; DWORD err; ULONG st; } c[] = {
        { "tt_syncfail_full", ERROR_DISK_FULL, 0xC000007F /* STATUS_DISK_FULL */ }, { "tt_syncfail_io", 0, 0 }, { "tt_syncgood", 0, 0 } };
    LONG (WINAPI *nt_flush)(HANDLE, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtFlushBuffersFile");
    int f0 = rfails;
    for (int i = 0; i < 3; i++) {
        ULONG_PTR io[2] = { 0 }; DWORD n = 0;
        HANDLE h = CreateFileA(c[i].name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "data", 4, &n, NULL) && n == 4);
        SetLastError(0);
        BOOL ok = FlushFileBuffers(h);
        DWORD e = GetLastError();
        ULONG st = (ULONG)nt_flush(h, io);
        printf("%s: FlushFileBuffers %d error %lu, NtFlushBuffersFile %#lx\n", c[i].name, ok, e, st);
        if (i == 2) RCHECK(ok && e == 0 && st == 0);
        else RCHECK(!ok && e != 0 && (st >> 30) == 3);
        if (c[i].err) RCHECK(e == c[i].err && st == c[i].st);
        CloseHandle(h);
    }
    /* stderr is tt_syncfail_full.err (run_tests.sh): a redirected standard handle is a file as any other */
    HANDLE redirected = GetStdHandle(STD_ERROR_HANDLE);
    ULONG_PTR io[2] = { 0 };
    SetLastError(0);
    RCHECK(!FlushFileBuffers(redirected) && GetLastError() == ERROR_DISK_FULL);
    RCHECK((ULONG)nt_flush(redirected, io) == 0xC000007F);
    return rfails != f0;
}
static void lock_cross(void) { test_lock_cross_process(); }
static void lock_io(void) { test_lock_io_cross_process(); }
static void file_ids(void) { test_file_ids(); }
static void five_bytes(const WCHAR *name)
{
    HANDLE h = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "12345", 5, &n, NULL) && n == 5);
    CloseHandle(h);
    SetLastError(0);
}
static void truncate_kept(const char *what, BOOL refused, DWORD error, DWORD want)
{
    WIN32_FILE_ATTRIBUTE_DATA d = { 0 };
    RCHECK(GetFileAttributesExA("truncread.bin", GetFileExInfoStandard, &d));
    if (refused && error == want && d.nFileSizeLow == 5) return;
    printf("FAIL: %s: %s, error %lu (%lu), size %lu of 5\n", what, refused ? "refused" : "opened", error, want, d.nFileSizeLow);
    rfails++;
}
/* functions that hand the program's access on to CreateFileW (bug: a call from Titania's own code was let off the rule, TRR-1) */
static void truncate_wrappers(void)
{
    static const WCHAR name[] = L"truncread.bin";
    HANDLE (WINAPI *from_app)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE) =
        (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "CreateFileFromAppW");
    RCHECK(from_app != NULL);
    if (from_app) {
        five_bytes(name);
        HANDLE h = from_app(name, GENERIC_READ, 7, NULL, TRUNCATE_EXISTING, 0, NULL);
        const DWORD e = GetLastError();
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        truncate_kept("CreateFileFromAppW", h == INVALID_HANDLE_VALUE, e, ERROR_INVALID_PARAMETER);
    }
    static const char *const lz[] = { "lz32.dll", "kernel32.dll", "kernelbase.dll" };
    int found = 0;
    for (int i = 0; i < 3; i++) {
        int (WINAPI *create)(const WCHAR *, DWORD, DWORD, DWORD, WCHAR *) = (void *)GetProcAddress(LoadLibraryA(lz[i]), "LZCreateFileW");
        void (WINAPI *lz_close)(int) = (void *)GetProcAddress(LoadLibraryA("lz32.dll"), "LZCloseFile");
        WCHAR expanded[MAX_PATH];
        if (!create) continue;
        found++;
        five_bytes(name);
        const int h = create(name, GENERIC_READ, 7, TRUNCATE_EXISTING, expanded);
        const DWORD e = GetLastError();
        if (h >= 0 && lz_close) lz_close(h);
        truncate_kept("LZCreateFileW", h == LZERROR_BADINHANDLE, e, ERROR_INVALID_PARAMETER);
    }
    RCHECK(found);
    /* the published UCRT source: _O_TRUNC is TRUNCATE_EXISTING, _O_RDONLY is GENERIC_READ, and the error 87 is EINVAL */
    static const char *const crt[] = { "ucrtbase.dll", "msvcrt.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(crt[i]);
        int (__cdecl *open)(const char *, int, ...) = (void *)GetProcAddress(m, "_open"), (__cdecl *close)(int) = (void *)GetProcAddress(m, "_close");
        int *(__cdecl *err)(void) = (void *)GetProcAddress(m, "_errno");
        unsigned long *(__cdecl *dos)(void) = (void *)GetProcAddress(m, "__doserrno");
        RCHECK(open && close && err && dos);
        if (!open || !close || !err || !dos) continue;
        five_bytes(name);
        *err() = 0;
        *dos() = 0;
        const int fd = open("truncread.bin", _O_TRUNC);
        const int e = *err();
        const DWORD d = *dos();
        if (fd >= 0) close(fd);
        truncate_kept(crt[i], fd == -1, d, ERROR_INVALID_PARAMETER);
        RCHECK(e == EINVAL);
    }
    /* ITextDocument::Open, tomReadOnly | tomTruncateExisting */
    static const GUID doc_iid = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
    LoadLibraryA("riched20.dll");
    HWND w = CreateWindowExW(0, L"RichEdit20W", L"", ES_MULTILINE, 0, 0, 100, 100, HWND_MESSAGE, NULL, NULL, NULL);
    IUnknown *ole = NULL;
    void ***doc = NULL;
    RCHECK(w && SendMessageW(w, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole) && ole && ole->lpVtbl->QueryInterface(ole, &doc_iid, (void **)&doc) == S_OK);
    if (doc) {
        VARIANT v;
        V_VT(&v) = VT_BSTR;
        V_BSTR(&v) = SysAllocString(name);
        five_bytes(name);
        const HRESULT hr = ((HRESULT (WINAPI *)(void *, VARIANT *, long, long))(*doc)[16])(doc, &v, 0x150, 0);
        ((ULONG (WINAPI *)(void *))(*doc)[2])(doc);
        truncate_kept("ITextDocument::Open", FAILED(hr), (DWORD)hr, (DWORD)HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
        SysFreeString(V_BSTR(&v));
    }
    if (ole) ole->lpVtbl->Release(ole);
    DestroyWindow(w);
}
/* TRUNCATE_EXISTING wants the GENERIC_WRITE bit itself, before the file is looked up; refused, the file keeps its content (recorded: run22
 * p42_sweep345, q1440.trunc.*. Bug: CreateFileW emptied it: GCC had split the function, so that the program counted as Titania itself) */
static void truncate_read(void)
{
    static const struct { DWORD access; BOOL opens; } rows[] = {
        { GENERIC_READ, FALSE }, { GENERIC_WRITE, TRUE }, { FILE_WRITE_DATA, FALSE }, { FILE_APPEND_DATA, FALSE }, { GENERIC_ALL, FALSE }, { DELETE, FALSE },
        { 0, FALSE }, { GENERIC_EXECUTE, FALSE }, { GENERIC_READ | FILE_WRITE_DATA, FALSE }, { GENERIC_READ | GENERIC_WRITE, TRUE },
        { MAXIMUM_ALLOWED, FALSE }, { FILE_WRITE_ATTRIBUTES, FALSE }, { FILE_GENERIC_WRITE, FALSE },
    };
    static const DWORD how[] = { TRUNCATE_EXISTING, CREATE_ALWAYS, OPEN_ALWAYS };
    for (unsigned i = 0; i < 2 * 3 * sizeof rows / sizeof *rows; i++) {
        const DWORD access = rows[i / 6].access, disposition = how[i / 2 % 3];
        const BOOL ansi = i & 1, opens = disposition != TRUNCATE_EXISTING || rows[i / 6].opens;
        const DWORD want = !opens ? ERROR_INVALID_PARAMETER : disposition == TRUNCATE_EXISTING ? 0 : ERROR_ALREADY_EXISTS;
        const DWORD size = opens && disposition != OPEN_ALWAYS ? 0 : 5;
        five_bytes(L"truncread.bin");
        HANDLE h = ansi ? CreateFileA("truncread.bin", access, 7, NULL, disposition, 0, NULL) : CreateFileW(L"truncread.bin", access, 7, NULL, disposition, 0, NULL);
        const DWORD e = GetLastError();
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        WIN32_FILE_ATTRIBUTE_DATA d = { 0 };
        RCHECK(GetFileAttributesExA("truncread.bin", GetFileExInfoStandard, &d));
        if ((h != INVALID_HANDLE_VALUE) != opens || e != want || d.nFileSizeLow != size) {
            printf("FAIL: CreateFile%c, access %08lx, disposition %lu: %s, error %lu (%lu), size %lu (%lu)\n", ansi ? 'A' : 'W', access, disposition,
                   h == INVALID_HANDLE_VALUE ? "refused" : "opened", e, want, d.nFileSizeLow, size);
            rfails++;
        }
    }
    truncate_wrappers();
    RCHECK(DeleteFileA("truncread.bin"));
    SetLastError(0);
    RCHECK(CreateFileW(L"truncread.bin", GENERIC_READ, 7, NULL, TRUNCATE_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    RCHECK(CreateFileW(L"truncread.bin", GENERIC_WRITE, 7, NULL, TRUNCATE_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
}
int main(int argc, char **argv) {
    if (argc > 1 && (!strncmp(argv[1], "share-", 6) || !strcmp(argv[1], "lock-try") || !strcmp(argv[1], "io-try") || !strcmp(argv[1], "lock-hold") || !strcmp(argv[1], "susp-io") || !strcmp(argv[1], "lock-spin"))) return share_child(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "fartime")) {   /* run_tests.sh: a directory with host-set far times */
        int r = test_far_times(argv[2]);
        printf(r ? "FILES FARTIME FAIL\n" : "FILES FARTIME OK\n");
        return r;
    }
    if (argc > 2 && !strcmp(argv[1], "ntpaths-peer")) return ntp_peer_child(strtoul(argv[2], NULL, 10));
    if (argc > 4 && !strcmp(argv[1], "ntpaths-guid")) return ntp_guid_child(argv[2], argv[3], argv[4]);
    if (argc > 1 && !strcmp(argv[1], "ntpaths")) {
        int r = test_nt_paths();
        printf(r ? "FILES NTPATHS FAIL\n" : "FILES NTPATHS OK\n");
        return r;
    }
    if (argc > 1 && !strcmp(argv[1], "syncfail")) {   /* with syncfail.so in LD_PRELOAD */
        int r = test_sync_fail();
        printf(r ? "FILES SYNCFAIL FAIL\n" : "FILES SYNCFAIL OK\n");
        return r;
    }
    if (argc > 1 && !strcmp(argv[1], "tempname")) {   /* this test alone */
        int r = test_temp_file_name();
        printf(r ? "FILES TEMPNAME FAIL\n" : "FILES TEMPNAME OK\n");
        return r;
    }
    static const struct part side[] = { PART(suspended_io_1), PART(suspended_io_2), PART(suspended_io_3), PART(test_lock_review_fixes), PART(lock_cross),
                                        PART(lock_io), PART(file_ids), PART(truncate_read) };
    if (!parts(side, 8, &rfails)) { if (!rfails) printf("FILES OK\n"); return rfails; }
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
        /* Topic 371 A6/C4/A14/C10: zero-syscall probes & pseudo-handle TYPE_MISMATCH on NtReadFile/NtWriteFile/NtLockFile/NtUnlockFile */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        DWORD oldp = 0;
        if (!ro || !guard || !bad) {
            printf("VirtualAlloc failed\n"); ok2 = 0;
            if (ro) VirtualFree(ro, 0, MEM_RELEASE);
            if (guard) VirtualFree(guard, 0, MEM_RELEASE);
            if (bad) VirtualFree(bad, 0, MEM_RELEASE);
        }
        else {
            if (nt_read(nf, NULL, NULL, NULL, NULL, rb, 4, NULL, NULL) != (LONG)0xC0000005) { printf("NtReadFile NULL io\n"); ok2 = 0; }
            if (nt_read(nf, NULL, NULL, NULL, (IOSB *)ro, rb, 4, NULL, NULL) != (LONG)0xC0000005) { printf("NtReadFile RO io\n"); ok2 = 0; }
            if (nt_read(nf, NULL, NULL, NULL, (IOSB *)guard, rb, 4, NULL, NULL) != (LONG)0x80000001) { printf("NtReadFile guard io\n"); ok2 = 0; }
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            if (nt_read(nf, NULL, NULL, NULL, &io, ro, 4, &off, NULL) != (LONG)0xC0000005) { printf("NtReadFile RO buf at EOF\n"); ok2 = 0; }
            if (nt_read(nf, NULL, NULL, NULL, &io, rb, 4, (LARGE_INTEGER *)bad, NULL) != (LONG)0xC0000005) { printf("NtReadFile bad off\n"); ok2 = 0; }
            if (nt_read(nf, NULL, NULL, NULL, &io, rb, 4, NULL, (ULONG *)bad) != (LONG)0xC0000005) { printf("NtReadFile bad key\n"); ok2 = 0; }
            if (nt_write(nf, NULL, NULL, NULL, NULL, "x", 1, NULL, NULL) != (LONG)0xC0000005) { printf("NtWriteFile NULL io\n"); ok2 = 0; }
            if (nt_write(nf, NULL, NULL, NULL, (IOSB *)ro, "x", 1, NULL, NULL) != (LONG)0xC0000005) { printf("NtWriteFile RO io\n"); ok2 = 0; }
            if (nt_write(nf, NULL, NULL, NULL, &io, bad, 4, NULL, NULL) != (LONG)0xC00000E8 /* STATUS_INVALID_USER_BUFFER */) { printf("NtWriteFile bad buf\n"); ok2 = 0; }
            if (nt_write(nf, NULL, NULL, NULL, &io, NULL, 0, NULL, NULL) != 0) { printf("NtWriteFile 0-len NULL buf\n"); ok2 = 0; }
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            const LONG_PTR pseudos[] = { -1, -2, -4, -5, -6 };
            for (size_t i = 0; i < sizeof pseudos / sizeof pseudos[0]; i++) {
                if (nt_read((HANDLE)pseudos[i], NULL, NULL, NULL, &io, rb, 4, NULL, NULL) != (LONG)0xC0000024) { printf("NtReadFile pseudo %lld\n", (long long)pseudos[i]); ok2 = 0; }
                if (nt_write((HANDLE)pseudos[i], NULL, NULL, NULL, &io, "a", 1, NULL, NULL) != (LONG)0xC0000024) { printf("NtWriteFile pseudo %lld\n", (long long)pseudos[i]); ok2 = 0; }
                if (nt_read(nf, (HANDLE)pseudos[i], NULL, NULL, &io, rb, 4, NULL, NULL) != (LONG)0xC0000024) { printf("NtReadFile pseudo ev %lld\n", (long long)pseudos[i]); ok2 = 0; }
            }
            if (nt_read(ev, NULL, NULL, NULL, &io, rb, 4, NULL, NULL) != (LONG)0xC0000024) { printf("NtReadFile ev handle\n"); ok2 = 0; }
            if (nt_read(nf, nf, NULL, NULL, &io, rb, 4, NULL, NULL) != (LONG)0xC0000024) { printf("NtReadFile file as ev\n"); ok2 = 0; }
            if (nt_read((HANDLE)(ULONG_PTR)0xdead0, NULL, NULL, NULL, &io, rb, 4, NULL, NULL) != (LONG)0xC0000008) { printf("NtReadFile invalid handle\n"); ok2 = 0; }
            nt_lock_fn nlk = (nt_lock_fn)GetProcAddress(ntdll, "NtLockFile");
            nt_unlock_fn nulk = (nt_unlock_fn)GetProcAddress(ntdll, "NtUnlockFile");
            if (nlk && nulk) {
                LARGE_INTEGER loff = { .QuadPart = 0 }, llen = { .QuadPart = 4 };
                if (nlk(nf, NULL, NULL, NULL, (NT_IOSB *)ro, &loff, &llen, 0, TRUE, TRUE) != (LONG)0xC0000005) { printf("NtLockFile RO io\n"); ok2 = 0; }
                if (nlk(nf, NULL, NULL, NULL, (NT_IOSB *)guard, &loff, &llen, 0, TRUE, TRUE) != (LONG)0x80000001) { printf("NtLockFile guard io\n"); ok2 = 0; }
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                if (nlk(nf, NULL, NULL, NULL, (NT_IOSB *)&io, (LARGE_INTEGER *)bad, &llen, 0, TRUE, TRUE) != (LONG)0xC0000005) { printf("NtLockFile bad off\n"); ok2 = 0; }
                if (nulk(nf, (NT_IOSB *)ro, &loff, &llen, 0) != (LONG)0xC0000005) { printf("NtUnlockFile RO io\n"); ok2 = 0; }
                for (size_t i = 0; i < sizeof pseudos / sizeof pseudos[0]; i++) {
                    if (nlk((HANDLE)pseudos[i], NULL, NULL, NULL, (NT_IOSB *)&io, &loff, &llen, 0, TRUE, TRUE) != (LONG)0xC0000024) { printf("NtLockFile pseudo %lld\n", (long long)pseudos[i]); ok2 = 0; }
                    if (nulk((HANDLE)pseudos[i], (NT_IOSB *)&io, &loff, &llen, 0) != (LONG)0xC0000024) { printf("NtUnlockFile pseudo %lld\n", (long long)pseudos[i]); ok2 = 0; }
                    if (nlk(nf, (HANDLE)pseudos[i], NULL, NULL, (NT_IOSB *)&io, &loff, &llen, 0, TRUE, TRUE) != (LONG)0xC0000024) { printf("NtLockFile pseudo ev %lld\n", (long long)pseudos[i]); ok2 = 0; }
                }
            }
            CloseHandle(ev);
            VirtualFree(ro, 0, MEM_RELEASE);
            VirtualFree(guard, 0, MEM_RELEASE);
            VirtualFree(bad, 0, MEM_RELEASE);
        }
        CloseHandle(nf); DeleteFileA("nt_io.txt");
        /* FILE_NO_INTERMEDIATE_BUFFERING + FILE_WRITE_TO_END_OF_FILE: the real end is what must be sector-aligned
         * (bug: the offset ~0 itself was checked, so every unbuffered write-to-end failed) */
        HANDLE uf = CreateFileA("nt_unbuf.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_NO_BUFFERING, NULL);
        char *sb = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD uw = 0; LARGE_INTEGER end = { .QuadPart = -1 }, usz = { 0 };
        FILE_END_OF_FILE_INFO eofi = { .EndOfFile.QuadPart = 4100 };
        if (uf == INVALID_HANDLE_VALUE || !sb || !WriteFile(uf, sb, 4096, &uw, NULL) || uw != 4096) { printf("unbuffered setup %lu\n", GetLastError()); ok2 = 0; }
        else {
            st = nt_write(uf, NULL, NULL, NULL, &io, sb, 512, &end, NULL);
            if (st || io.Information != 512 || !GetFileSizeEx(uf, &usz) || usz.QuadPart != 4608) { printf("unbuffered write-to-end %#lx %lld\n", st, (long long)usz.QuadPart); ok2 = 0; }
            if ((st = nt_write(uf, NULL, NULL, NULL, &io, sb, 100, &end, NULL)) != (LONG)0xC000000D) { printf("unbuffered write-to-end 100 bytes %#lx\n", st); ok2 = 0; }
            if (!SetFileInformationByHandle(uf, FileEndOfFileInfo, &eofi, sizeof eofi)) { printf("unbuffered SetEndOfFile %lu\n", GetLastError()); ok2 = 0; }
            else if ((st = nt_write(uf, NULL, NULL, NULL, &io, sb, 512, &end, NULL)) != (LONG)0xC000000D) { printf("unbuffered write-to-end at 4100 %#lx\n", st); ok2 = 0; }
        }
        if (sb) VirtualFree(sb, 0, MEM_RELEASE);
        if (uf != INVALID_HANDLE_VALUE) CloseHandle(uf);
        DeleteFileA("nt_unbuf.bin");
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
    {   /* a drive letter without a drive: ERROR_FILE_NOT_FOUND (Windows 10.0.26100) */
        WCHAR nodrv[] = L"?:\\foo";
        DWORD dm = GetLogicalDrives();
        for (int d = 25; d >= 3 && nodrv[0] == '?'; d--) if (!(dm & (1u << d))) nodrv[0] = (WCHAR)('A' + d);
        SetLastError(0xdeadbeef);
        if (nodrv[0] != '?' && (GetVolumePathNameW(nodrv, vol, MAX_PATH) || GetLastError() != ERROR_FILE_NOT_FOUND)) { printf("GetVolumePathNameW no drive\n"); ok2 = 0; }
    }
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
    rf |= test_lock_io();
    rf |= test_nt_lock_file();
    rf |= test_lz();
    rf |= test_more_file_calls();
    rf |= test_sync_handle_overlapped_offset();
    rf |= test_set_file_pointer_errors();
    rf |= test_write_to_end();
    test_share_matrix();
    test_share_cross_process();
    test_share_eviction();
    test_delete_open_file();
    test_delete_on_close();
    test_disposition();
    test_rename();
    test_copy_file();
    test_path_edges();
    test_running_image();
    rf |= test_drive_types();
    rf |= test_temp_file_name();
    rf |= test_syswow64_alias();
    rf |= test_dir_symlink();
    rf |= test_prefix_links();
    rf |= test_reparse_points();
    rf |= test_creation_time();
    /* Topic 382: NtDeleteFile / ZwDeleteFile and NtFlushBuffersFileEx / ZwFlushBuffersFileEx */
    {
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } F_USTR;
        typedef struct { ULONG Length; HANDLE RootDirectory; F_USTR *ObjectName; ULONG Attributes; void *sd, *qos; } F_OA;
        typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } F_IOSB;
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        LONG (WINAPI *pNtDel)(F_OA *) = (void *)GetProcAddress(nt, "NtDeleteFile");
        LONG (WINAPI *pZwDel)(F_OA *) = (void *)GetProcAddress(nt, "ZwDeleteFile");
        LONG (WINAPI *pNtFlushEx)(HANDLE, ULONG, void *, ULONG, F_IOSB *) = (void *)GetProcAddress(nt, "NtFlushBuffersFileEx");
        LONG (WINAPI *pZwFlushEx)(HANDLE, ULONG, void *, ULONG, F_IOSB *) = (void *)GetProcAddress(nt, "ZwFlushBuffersFileEx");
        RCHECK(pNtDel && pZwDel && pNtFlushEx && pZwFlushEx);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        if (pNtDel && pZwDel) {
            WCHAR cwd[MAX_PATH], ntpath[MAX_PATH + 32];
            GetCurrentDirectoryW(MAX_PATH, cwd);
            /* Create and delete a regular file via NtDeleteFile */
            HANDLE f = CreateFileW(L"ntdel_382.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            RCHECK(f != INVALID_HANDLE_VALUE);
            CloseHandle(f);
            _snwprintf(ntpath, MAX_PATH + 32, L"\\??\\%s\\ntdel_382.tmp", cwd);
            F_USTR u = { (USHORT)(wcslen(ntpath) * 2), (USHORT)(wcslen(ntpath) * 2 + 2), ntpath };
            F_OA oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
            RCHECK(pNtDel(&oa) == 0);
            RCHECK(GetFileAttributesW(L"ntdel_382.tmp") == INVALID_FILE_ATTRIBUTES);
            /* Missing file -> STATUS_OBJECT_NAME_NOT_FOUND */
            RCHECK(pZwDel(&oa) == (LONG)0xC0000034);
            /* Read-only file -> STATUS_CANNOT_DELETE */
            f = CreateFileW(L"ntdel_ro_382.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            RCHECK(f != INVALID_HANDLE_VALUE);
            CloseHandle(f);
            RCHECK(SetFileAttributesW(L"ntdel_ro_382.tmp", FILE_ATTRIBUTE_READONLY));
            _snwprintf(ntpath, MAX_PATH + 32, L"\\??\\%s\\ntdel_ro_382.tmp", cwd);
            u.Length = (USHORT)(wcslen(ntpath) * 2); u.MaximumLength = u.Length + 2; u.Buffer = ntpath;
            RCHECK(pNtDel(&oa) == (LONG)0xC0000121);
            RCHECK(GetFileAttributesW(L"ntdel_ro_382.tmp") != INVALID_FILE_ATTRIBUTES);
            SetFileAttributesW(L"ntdel_ro_382.tmp", FILE_ATTRIBUTE_NORMAL);
            RCHECK(pZwDel(&oa) == 0);
            /* Empty directory vs non-empty directory */
            CreateDirectoryW(L"ntdel_dir_382", NULL);
            f = CreateFileW(L"ntdel_dir_382\\inside.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            _snwprintf(ntpath, MAX_PATH + 32, L"\\??\\%s\\ntdel_dir_382", cwd);
            u.Length = (USHORT)(wcslen(ntpath) * 2); u.MaximumLength = u.Length + 2; u.Buffer = ntpath;
            RCHECK(pNtDel(&oa) == 0);   /* Win11 NtDeleteFile on non-empty dir returns STATUS_SUCCESS and leaves dir intact */
            RCHECK(GetFileAttributesW(L"ntdel_dir_382") != INVALID_FILE_ATTRIBUTES);
            /* Delete inside file via RootDirectory */
            HANDLE d = CreateFileW(L"ntdel_dir_382", FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            RCHECK(d != INVALID_HANDLE_VALUE);
            if (d != INVALID_HANDLE_VALUE) {
                F_USTR rel = { (USHORT)(wcslen(L"inside.tmp") * 2), (USHORT)(wcslen(L"inside.tmp") * 2 + 2), L"inside.tmp" };
                F_OA roa = { sizeof roa, d, &rel, 0x40, NULL, NULL };
                RCHECK(pNtDel(&roa) == 0);
                CloseHandle(d);
            }
            RCHECK(pNtDel(&oa) == 0);   /* now empty */
            /* Win11 NtDeleteFile opens without FILE_OPEN_REPARSE_POINT: deletes the target, leaving the symlink intact */
            f = CreateFileW(L"ntdel_tgt_382.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            if (CreateSymbolicLinkW(L"ntdel_lnk_382.tmp", L"ntdel_tgt_382.tmp", 0)) {
                _snwprintf(ntpath, MAX_PATH + 32, L"\\??\\%s\\ntdel_lnk_382.tmp", cwd);
                u.Length = (USHORT)(wcslen(ntpath) * 2); u.MaximumLength = u.Length + 2; u.Buffer = ntpath;
                RCHECK(pNtDel(&oa) == 0);
                RCHECK(GetFileAttributesW(L"ntdel_tgt_382.tmp") == INVALID_FILE_ATTRIBUTES);
                RCHECK(GetFileAttributesW(L"ntdel_lnk_382.tmp") != INVALID_FILE_ATTRIBUTES);
                DeleteFileW(L"ntdel_lnk_382.tmp");
            }
            DeleteFileW(L"ntdel_tgt_382.tmp");
            /* Refuse drive root, bad syntax, pseudo-handle RootDirectory, bad/guard pointers */
            F_USTR root_u = { 14, 16, L"\\??\\C:\\" };
            F_OA root_oa = { sizeof root_oa, NULL, &root_u, 0x40, NULL, NULL };
            RCHECK(pNtDel(&root_oa) == (LONG)0xC0000043);
            F_USTR badsyn_u = { 14, 16, L"foo.tmp" };
            F_OA badsyn_oa = { sizeof badsyn_oa, NULL, &badsyn_u, 0x40, NULL, NULL };
            RCHECK(pNtDel(&badsyn_oa) == (LONG)0xC000003B);
            F_OA badroot_oa = { sizeof badroot_oa, (HANDLE)(INT_PTR)-1, &badsyn_u, 0x40, NULL, NULL };
            RCHECK(pNtDel(&badroot_oa) == (LONG)0xC0000024);
            RCHECK(pNtDel(NULL) == (LONG)0xC0000005);
            if (noacc) RCHECK(pNtDel((F_OA *)noacc) == (LONG)0xC0000005);
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                RCHECK(pNtDel((F_OA *)guard) == (LONG)0x80000001);
            }
        }
        if (pNtFlushEx && pZwFlushEx) {
            HANDLE fw = CreateFileW(L"ntflush_382.tmp", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, CREATE_ALWAYS, 0, NULL);
            HANDLE fr = CreateFileW(L"ntflush_382.tmp", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, 0, NULL);
            HANDLE fa = CreateFileW(L"ntflush_382.tmp", FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, 0, NULL);
            RCHECK(fw != INVALID_HANDLE_VALUE && fr != INVALID_HANDLE_VALUE && fa != INVALID_HANDLE_VALUE);
            DWORD bw = 0; WriteFile(fw, "abc", 3, &bw, NULL);
            F_IOSB io = { { (LONG)0x1234 }, 99 };
            RCHECK(pNtFlushEx(fw, 0, NULL, 0, &io) == 0 && io.Status == 0 && io.Information == 0);
            RCHECK(pNtFlushEx(fw, 1 /* FLUSH_FLAGS_FILE_DATA_ONLY */, NULL, 0, &io) == 0 && io.Status == 0);
            RCHECK(pZwFlushEx(fw, 2 /* FLUSH_FLAGS_NO_SYNC */, NULL, 0, &io) == 0 && io.Status == 0);
            RCHECK(pNtFlushEx(fw, 4 /* FLUSH_FLAGS_FILE_DATA_SYNC_ONLY */, NULL, 0, &io) == 0 && io.Status == 0);
            RCHECK(pNtFlushEx(fa, 1, NULL, 0, &io) == 0 && io.Status == 0);
            /* Invalid flags & reserved Parameters / ParametersSize (M2) */
            RCHECK(pNtFlushEx(fw, 3, NULL, 0, &io) == (LONG)0xC000000D);
            RCHECK(pNtFlushEx(fw, 8, NULL, 0, &io) == (LONG)0xC000000D);
            {
                BYTE dummy_p[16] = { 0 };
                RCHECK(pNtFlushEx(fw, 0, dummy_p, sizeof dummy_p, &io) == (LONG)0xC000000D);
                RCHECK(pNtFlushEx(fw, 0, dummy_p, 0, &io) == (LONG)0xC000000D);
            }
            /* Read-only handle denied */
            RCHECK(pNtFlushEx(fr, 0, NULL, 0, &io) == (LONG)0xC0000022);
            /* Handle & pseudo-handle checks */
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            RCHECK(pNtFlushEx(NULL, 0, NULL, 0, &io) == (LONG)0xC0000008);
            RCHECK(pNtFlushEx((HANDLE)(INT_PTR)-1, 0, NULL, 0, &io) == (LONG)0xC0000024);
            RCHECK(pNtFlushEx((HANDLE)(INT_PTR)-2, 0, NULL, 0, &io) == (LONG)0xC0000024);
            RCHECK(pNtFlushEx((HANDLE)(INT_PTR)-4, 0, NULL, 0, &io) == (LONG)0xC0000024);
            if (ev) { RCHECK(pNtFlushEx(ev, 0, NULL, 0, &io) == (LONG)0xC0000024); CloseHandle(ev); }
            /* Bad & guard pointers */
            RCHECK(pNtFlushEx(fw, 0, NULL, 0, NULL) == (LONG)0xC0000005);
            if (ro) RCHECK(pNtFlushEx(fw, 0, NULL, 0, (F_IOSB *)ro) == (LONG)0xC0000005);
            if (noacc) RCHECK(pNtFlushEx(fw, 0, noacc, 16, &io) == (LONG)0xC0000005);
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                RCHECK(pNtFlushEx(fw, 0, NULL, 0, (F_IOSB *)guard) == (LONG)0x80000001);
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                RCHECK(pNtFlushEx(fw, 0, guard, 16, &io) == (LONG)0x80000001);
            }
            CloseHandle(fa); CloseHandle(fr); CloseHandle(fw);
            DeleteFileW(L"ntflush_382.tmp");
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
        rf |= rfails;
    }
    rf |= sfails;
    int ok = strcmp(buf, "hello file\n") == 0 && n >= 1 && ok2 && !rf;
    printf("%s\n", ok ? "FILES OK" : "FILES FAIL");
    return !ok;
}
