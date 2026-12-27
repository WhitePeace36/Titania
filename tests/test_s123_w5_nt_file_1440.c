/*
 * Sweep 123 Wave 5 regression test (12 Win11 26100 bugs):
 *   NFP-03/57: NtSetInformationFile(FileBasicInformation) & SetFileTime -1 freeze / -2 unfreeze / <-2 invalid
 *   NFP-05/58: NtSetInformationFile(FileAllocationInformation) & SetFileInformationByHandle(FileAllocationInfo) 4096B cluster rounding
 *   NFP-07:    NtQueryAttributesFile/Full/ByName trailing '\' -> STATUS_NOT_A_DIRECTORY; NtDeleteFile drive root -> STATUS_SHARING_VIOLATION
 *   NFP-09:    NtQueryDirectoryFileEx SL_NO_CURSOR_UPDATE (0x10) preserves enumeration cursor
 *   NFP-10:    RtlIsNameInExpression pre-upcased expr contract vs RtlIsNameInUnUpcasedExpression; FileFsAttributeInformation min_len=16
 *   NFP-14:    NtQueryInformationProcess(ProcessCommandLineInformation=60) trailing NUL (+2)
 *   NFP-19:    NtSetInformationThread/NtQueryInformationThread(ThreadNameInformation=38) embedded NUL preservation
 *   NFP-36:    CreatePipe SetFilePointer(FILE_CURRENT,0)==0/0 and 0-byte ReadFile(EOF)->109 / WriteFile(closed reader)->232
 *   NFP-39:    DuplicateHandle/NtDuplicateObject(DUPLICATE_CLOSE_SOURCE) on HANDLE_FLAG_PROTECT_FROM_CLOSE returns TRUE/0 keeping handle open
 *   NFP-51:    LockFileEx ignores unknown dwFlags bits (e.g. 0x4) while rejecting dwReserved!=0
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu) ", __LINE__, #c, (unsigned long)GetLastError()); \
        printf(__VA_ARGS__); printf("\n"); fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *Sd, *Qos; } OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; } u; ULONG_PTR Information; } IOSB_;
typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    ULONG FileAttributes;
} FBI_;

static NTSTATUS_ (WINAPI *pNtSetInfoFile)(HANDLE, IOSB_ *, void *, ULONG, int);
static NTSTATUS_ (WINAPI *pNtQueryInfoFile)(HANDLE, IOSB_ *, void *, ULONG, int);
static NTSTATUS_ (WINAPI *pNtQueryAttrs)(OA_ *, void *);
static NTSTATUS_ (WINAPI *pNtQueryFullAttrs)(OA_ *, void *);
static NTSTATUS_ (WINAPI *pNtQueryByName)(OA_ *, IOSB_ *, void *, ULONG, int);
static NTSTATUS_ (WINAPI *pNtDeleteFile)(OA_ *);
static NTSTATUS_ (WINAPI *pNtQueryDirEx)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, ULONG, US_ *);
static NTSTATUS_ (WINAPI *pNtQueryVolInfo)(HANDLE, IOSB_ *, void *, ULONG, int);
static NTSTATUS_ (WINAPI *pNtQueryInfoProc)(HANDLE, int, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pNtQueryInfoThread)(HANDLE, int, void *, ULONG, ULONG *);
static NTSTATUS_ (WINAPI *pNtSetInfoThread)(HANDLE, int, void *, ULONG);
static NTSTATUS_ (WINAPI *pNtDupObj)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
static NTSTATUS_ (WINAPI *pNtClose)(HANDLE);
static BOOLEAN   (WINAPI *pRtlIsNameInExpr)(const US_ *, const US_ *, BOOLEAN, const WCHAR *);
static BOOLEAN   (WINAPI *pRtlIsNameInUnUp)(const US_ *, const US_ *, BOOLEAN, const WCHAR *);
static HRESULT   (WINAPI *pSetThreadDesc)(HANDLE, PCWSTR);
static HRESULT   (WINAPI *pGetThreadDesc)(HANDLE, PWSTR *);

static void init_us(US_ *u, const WCHAR *s)
{
    USHORT l = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = l;
    u->MaximumLength = (USHORT)(l + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static WCHAR g_dir[MAX_PATH];

static void mk_path(WCHAR *out, size_t cap, const WCHAR *leaf)
{
    _snwprintf(out, cap, L"%ls\\%ls", g_dir, leaf);
}

static void mk_ntpath(WCHAR *out, size_t cap, const WCHAR *leaf)
{
    _snwprintf(out, cap, L"\\??\\%ls\\%ls", g_dir, leaf);
}

/* NFP-03: NtSetInformationFile(FileBasicInformation) -1 freeze / -2 unfreeze / <-2 invalid */
static void test_nfp03_filebasic_freeze(void)
{
    WCHAR p[MAX_PATH];
    mk_path(p, MAX_PATH, L"nfp03.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp03");
    if (h == INVALID_HANDLE_VALUE) return;

    DWORD nw = 0;
    CHECK(WriteFile(h, "A", 1, &nw, NULL) && nw == 1, "write A");

    const LONGLONG past = 132223104000000000LL; /* 2020-01-01 */
    IOSB_ io = {};
    FBI_ bi = {};
    bi.LastWriteTime.QuadPart = past;
    NTSTATUS_ st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == 0, "set past st=%#lx", (unsigned long)st);

    FBI_ q = {};
    st = pNtQueryInfoFile(h, &io, &q, sizeof q, 4);
    CHECK(st == 0 && q.LastWriteTime.QuadPart == past, "query past=%lld", (long long)q.LastWriteTime.QuadPart);

    /* Freeze LastWriteTime (-1) */
    memset(&bi, 0, sizeof bi);
    bi.LastWriteTime.QuadPart = -1LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == 0, "freeze -1 st=%#lx", (unsigned long)st);
    CHECK(WriteFile(h, "B", 1, &nw, NULL) && nw == 1, "write B while frozen");
    memset(&q, 0, sizeof q);
    st = pNtQueryInfoFile(h, &io, &q, sizeof q, 4);
    CHECK(st == 0 && q.LastWriteTime.QuadPart == past, "mtime must stay frozen: got=%lld want=%lld",
          (long long)q.LastWriteTime.QuadPart, (long long)past);

    /* Unfreeze LastWriteTime (-2) */
    memset(&bi, 0, sizeof bi);
    bi.LastWriteTime.QuadPart = -2LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == 0, "unfreeze -2 st=%#lx", (unsigned long)st);
    CHECK(WriteFile(h, "C", 1, &nw, NULL) && nw == 1, "write C after unfreeze");
    memset(&q, 0, sizeof q);
    st = pNtQueryInfoFile(h, &io, &q, sizeof q, 4);
    CHECK(st == 0 && q.LastWriteTime.QuadPart > past, "mtime must advance after unfreeze: got=%lld",
          (long long)q.LastWriteTime.QuadPart);
    LONGLONG after_unfreeze = q.LastWriteTime.QuadPart;

    /* Reject < -2 in any timestamp field */
    memset(&bi, 0, sizeof bi);
    bi.LastWriteTime.QuadPart = -3LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == (NTSTATUS_)0xC000000D, "LastWriteTime=-3 st=%#lx", (unsigned long)st);

    memset(&bi, 0, sizeof bi);
    bi.CreationTime.QuadPart = -3LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == (NTSTATUS_)0xC000000D, "CreationTime=-3 st=%#lx", (unsigned long)st);

    memset(&bi, 0, sizeof bi);
    bi.LastAccessTime.QuadPart = -100LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == (NTSTATUS_)0xC000000D, "LastAccessTime=-100 st=%#lx", (unsigned long)st);

    memset(&bi, 0, sizeof bi);
    bi.ChangeTime.QuadPart = -3LL;
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == (NTSTATUS_)0xC000000D, "ChangeTime=-3 st=%#lx", (unsigned long)st);

    /* All zero leaves mtime unchanged */
    memset(&bi, 0, sizeof bi);
    st = pNtSetInfoFile(h, &io, &bi, sizeof bi, 4);
    CHECK(st == 0, "all-zero st=%#lx", (unsigned long)st);
    st = pNtQueryInfoFile(h, &io, &q, sizeof q, 4);
    CHECK(st == 0 && q.LastWriteTime.QuadPart == after_unfreeze, "all-zero kept mtime");

    CloseHandle(h);
    DeleteFileW(p);
}

/* NFP-57: SetFileTime -1 freeze & FileBasicInfo attributes preservation */
static void test_nfp57_setfiletime_freeze(void)
{
    WCHAR p[MAX_PATH];
    mk_path(p, MAX_PATH, L"nfp57.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp57");
    if (h == INVALID_HANDLE_VALUE) return;

    DWORD nw = 0;
    CHECK(WriteFile(h, "A", 1, &nw, NULL) && nw == 1, "write A");

    FILETIME past = { 0x62800000u, 0x01D5C02Cu };
    FILETIME frz  = { 0xFFFFFFFFu, 0xFFFFFFFFu };
    FILETIME unfr = { 0xFFFFFFFEu, 0xFFFFFFFFu };
    FILETIME bad  = { 0xFFFFFFFDu, 0xFFFFFFFFu };
    FILETIME wt = {};

    CHECK(SetFileTime(h, NULL, NULL, &past), "SetFileTime past");
    CHECK(GetFileTime(h, NULL, NULL, &wt) && wt.dwLowDateTime == past.dwLowDateTime &&
          wt.dwHighDateTime == past.dwHighDateTime, "GetFileTime past");

    CHECK(SetFileTime(h, NULL, NULL, &frz), "SetFileTime freeze");
    CHECK(WriteFile(h, "B", 1, &nw, NULL) && nw == 1, "WriteFile while frozen");
    CHECK(GetFileTime(h, NULL, NULL, &wt) && wt.dwLowDateTime == past.dwLowDateTime &&
          wt.dwHighDateTime == past.dwHighDateTime, "mtime frozen after WriteFile");

    FILE_BASIC_INFO bi = {};
    bi.FileAttributes = FILE_ATTRIBUTE_READONLY;
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi), "set READONLY");
    DWORD attrs = GetFileAttributesW(p);
    CHECK((attrs & FILE_ATTRIBUTE_READONLY) != 0, "is READONLY");
    CHECK(GetFileTime(h, NULL, NULL, &wt) && wt.dwLowDateTime == past.dwLowDateTime &&
          wt.dwHighDateTime == past.dwHighDateTime, "mtime preserved across READONLY");

    bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi), "clear READONLY");
    CHECK((GetFileAttributesW(p) & FILE_ATTRIBUTE_READONLY) == 0, "READONLY cleared");

    /* Invalid -3 rejected with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!SetFileTime(h, NULL, NULL, &bad) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetFileTime(-3) -> 87");

    /* Unfreeze via -2 -> WriteFile advances mtime */
    CHECK(SetFileTime(h, NULL, NULL, &unfr), "SetFileTime unfreeze");
    CHECK(WriteFile(h, "C", 1, &nw, NULL) && nw == 1, "WriteFile after unfreeze");
    CHECK(GetFileTime(h, NULL, NULL, &wt) &&
          (((uint64_t)wt.dwHighDateTime << 32) | wt.dwLowDateTime) >
          (((uint64_t)past.dwHighDateTime << 32) | past.dwLowDateTime), "mtime advanced after unfreeze");

    HANDLE hrd = CreateFileW(p, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hrd != INVALID_HANDLE_VALUE, "open rd-only");
    if (hrd != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(!SetFileTime(hrd, NULL, NULL, &past) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetFileTime without FILE_WRITE_ATTRIBUTES -> 5");
        CloseHandle(hrd);
    }

    CloseHandle(h);
    DeleteFileW(p);

    /* Review finding #3: overlapped ReadFile (frozen LastAccessTime) and WriteFile (frozen LastWriteTime)
     * must bypass io_uring and preserve frozen timestamps. */
    mk_path(p, MAX_PATH, L"nfp57_ov.bin");
    HANDLE hov = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hov != INVALID_HANDLE_VALUE, "create nfp57_ov");
    if (hov != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov = {};
        ov.hEvent = ev;
        DWORD xfer = 0;
        BOOL ok = WriteFile(hov, "INIT", 4, &xfer, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(hov, &ov, &xfer, TRUE);
        CHECK(ok && xfer == 4, "ov initial write");

        FILETIME at_past = past, wt_past = past;
        CHECK(SetFileTime(hov, NULL, &at_past, &wt_past), "ov SetFileTime past");
        CHECK(SetFileTime(hov, NULL, &frz, &frz), "ov SetFileTime freeze atime+mtime");

        ResetEvent(ev);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ov.Offset = 4;
        ok = WriteFile(hov, "MORE", 4, &xfer, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(hov, &ov, &xfer, TRUE);
        CHECK(ok && xfer == 4, "ov frozen write");

        ResetEvent(ev);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        char rbuf[8] = {};
        ok = ReadFile(hov, rbuf, 8, &xfer, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(hov, &ov, &xfer, TRUE);
        CHECK(ok && xfer == 8 && memcmp(rbuf, "INITMORE", 8) == 0, "ov frozen read");

        FILETIME got_a = {}, got_w = {};
        CHECK(GetFileTime(hov, NULL, &got_a, &got_w), "ov GetFileTime");
        CHECK(got_a.dwLowDateTime == past.dwLowDateTime && got_a.dwHighDateTime == past.dwHighDateTime,
              "ov frozen atime preserved across overlapped ReadFile");
        CHECK(got_w.dwLowDateTime == past.dwLowDateTime && got_w.dwHighDateTime == past.dwHighDateTime,
              "ov frozen mtime preserved across overlapped WriteFile");

        CloseHandle(ev);
        CloseHandle(hov);
        DeleteFileW(p);
    }
}

/* NFP-05 & NFP-58: FileAllocationInformation / FileAllocationInfo 4096B cluster rounding */
static void test_nfp05_58_alloc_cluster(void)
{
    WCHAR p[MAX_PATH];
    mk_path(p, MAX_PATH, L"nfp05.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp05");
    if (h == INVALID_HANDLE_VALUE) return;

    DWORD nw = 0;
    CHECK(WriteFile(h, "ABCD", 4, &nw, NULL) && nw == 4, "write ABCD");

    IOSB_ io = {};
    LONGLONG val = 8192;
    CHECK(pNtSetInfoFile(h, &io, &val, sizeof val, 20) == 0, "set EOF 8192");
    LARGE_INTEGER sz = {};
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 8192, "sz=8192");

    /* Allocation=2 rounds up to 4096 -> truncates EOF from 8192 to 4096 */
    val = 2;
    CHECK(pNtSetInfoFile(h, &io, &val, sizeof val, 19) == 0, "set Alloc 2");
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 4096, "Alloc 2 must round to 4096, got=%lld", (long long)sz.QuadPart);

    /* Allocation=16384 above EOF -> EOF stays 4096 */
    val = 16384;
    CHECK(pNtSetInfoFile(h, &io, &val, sizeof val, 19) == 0, "set Alloc 16384");
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 4096, "Alloc 16384 keeps EOF 4096, got=%lld", (long long)sz.QuadPart);

    /* Allocation=0 -> truncates EOF to 0 */
    val = 0;
    CHECK(pNtSetInfoFile(h, &io, &val, sizeof val, 19) == 0, "set Alloc 0");
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 0, "Alloc 0 cuts EOF to 0, got=%lld", (long long)sz.QuadPart);

    /* NFP-58: SetFileInformationByHandle(FileEndOfFileInfo=4096) then FileAllocationInfo=2 -> EOF stays 4096 */
    FILE_END_OF_FILE_INFO eofi = {};
    eofi.EndOfFile.QuadPart = 4096;
    CHECK(SetFileInformationByHandle(h, FileEndOfFileInfo, &eofi, sizeof eofi), "SFIBH EOF 4096");
    FILE_ALLOCATION_INFO alli = {};
    alli.AllocationSize.QuadPart = 2;
    CHECK(SetFileInformationByHandle(h, FileAllocationInfo, &alli, sizeof alli), "SFIBH Alloc 2");
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 4096, "SFIBH Alloc 2 keeps EOF 4096, got=%lld", (long long)sz.QuadPart);

    /* Negative allocation -> STATUS_INVALID_PARAMETER */
    val = -1;
    CHECK(pNtSetInfoFile(h, &io, &val, sizeof val, 19) == (NTSTATUS_)0xC000000D, "Alloc -1 -> C000000D");

    CloseHandle(h);
    DeleteFileW(p);
}

/* NFP-07: trailing '\' on file -> STATUS_NOT_A_DIRECTORY; NtDeleteFile drive root -> STATUS_SHARING_VIOLATION */
static void test_nfp07_trailing_and_root_delete(void)
{
    WCHAR p[MAX_PATH], ntp[MAX_PATH + 32];
    mk_path(p, MAX_PATH, L"nfp07.txt");
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp07.txt");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, "HELLO", 5, &nw, NULL);
        CloseHandle(h);
    }

    mk_ntpath(ntp, MAX_PATH + 32, L"nfp07.txt\\");
    US_ u = {};
    init_us(&u, ntp);
    OA_ oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
    BYTE buf[128] = {};
    NTSTATUS_ st = pNtQueryAttrs(&oa, buf);
    CHECK(st == (NTSTATUS_)0xC0000103, "NtQueryAttributesFile(file\\) got=%#lx want=0xC0000103", (unsigned long)st);

    st = pNtQueryFullAttrs(&oa, buf);
    CHECK(st == (NTSTATUS_)0xC0000103, "NtQueryFullAttributesFile(file\\) got=%#lx want=0xC0000103", (unsigned long)st);

    if (pNtQueryByName) {
        IOSB_ io = {};
        st = pNtQueryByName(&oa, &io, buf, 72, 68 /* FileStatInformation */);
        CHECK(st == (NTSTATUS_)0xC0000103, "NtQueryInformationByName(file\\) got=%#lx want=0xC0000103", (unsigned long)st);
    }

    /* Drive root NtDeleteFile -> STATUS_SHARING_VIOLATION (0xC0000043) */
    US_ ru = {};
    init_us(&ru, L"\\??\\C:\\");
    OA_ roa = { sizeof roa, NULL, &ru, 0x40, NULL, NULL };
    st = pNtDeleteFile(&roa);
    CHECK(st == (NTSTATUS_)0xC0000043, "NtDeleteFile(\\??\\C:\\) got=%#lx want=0xC0000043", (unsigned long)st);

    DeleteFileW(p);
}

/* NFP-09: NtQueryDirectoryFileEx SL_NO_CURSOR_UPDATE (0x10) */
static void test_nfp09_qdirex_no_cursor_update(void)
{
    if (!pNtQueryDirEx) { CHECK(0, "NtQueryDirectoryFileEx missing"); return; }
    WCHAR d[MAX_PATH], f[MAX_PATH];
    mk_path(d, MAX_PATH, L"qdex09");
    CHECK(CreateDirectoryW(d, NULL), "mkdir qdex09");
    static const WCHAR *names[3] = { L"qdex09\\a.txt", L"qdex09\\b.txt", L"qdex09\\c.txt" };
    for (int i = 0; i < 3; i++) {
        mk_path(f, MAX_PATH, names[i]);
        HANDLE fh = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    }

    HANDLE hd = CreateFileW(d, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open qdex09");
    if (hd != INVALID_HANDLE_VALUE) {
        BYTE b1[256] = {}, b2[256] = {}, b3[256] = {};
        IOSB_ io = {};
        NTSTATUS_ s1 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, b1, sizeof b1, 12, 0x02 | 0x10, NULL);
        NTSTATUS_ s2 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, b2, sizeof b2, 12, 0x02, NULL);
        NTSTATUS_ s3 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, b3, sizeof b3, 12, 0x02, NULL);
        ULONG l1 = *(ULONG *)(b1 + 8), l2 = *(ULONG *)(b2 + 8), l3 = *(ULONG *)(b3 + 8);
        CHECK(s1 == 0 && s2 == 0 && s3 == 0, "qdirex statuses %#lx %#lx %#lx",
              (unsigned long)s1, (unsigned long)s2, (unsigned long)s3);
        CHECK(l1 == l2 && l1 > 0 && memcmp(b1 + 12, b2 + 12, l1) == 0,
              "SL_NO_CURSOR_UPDATE must repeat first entry");
        CHECK(l3 > 0 && (l3 != l2 || memcmp(b2 + 12, b3 + 12, l2) != 0),
              "next call without SL_NO_CURSOR_UPDATE must advance");
        /* Unknown flag bit 0x80000000 ignored on Win11 */
        NTSTATUS_ s4 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, b1, sizeof b1, 12, 0x80000000u, NULL);
        CHECK(s4 == 0, "bogus flag st=%#lx", (unsigned long)s4);
        CloseHandle(hd);
    }

    for (int i = 0; i < 3; i++) { mk_path(f, MAX_PATH, names[i]); DeleteFileW(f); }
    RemoveDirectoryW(d);
}

/* NFP-10: RtlIsNameInExpression upcase contract & FileFsAttributeInformation min_len=16 */
static void test_nfp10_expr_and_fsattr(void)
{
    US_ e_up = {}, e_lo = {}, n_lo = {}, n_up = {}, n_sm = {};
    init_us(&e_up, L"FOO*.TXT");
    init_us(&e_lo, L"foo*.txt");
    init_us(&n_lo, L"foobar.txt");
    init_us(&n_up, L"FOOBAR.TXT");
    init_us(&n_sm, L"foo.txt");

    CHECK(pRtlIsNameInExpr(&e_up, &n_lo, TRUE, NULL) == TRUE, "upcased expr matches lowercase name");
    CHECK(pRtlIsNameInExpr(&e_lo, &n_up, TRUE, NULL) == FALSE, "lowercase expr must NOT match with IgnoreCase=TRUE");
    CHECK(pRtlIsNameInExpr(&e_lo, &n_sm, TRUE, NULL) == FALSE, "lowercase expr vs lowercase name with IgnoreCase=TRUE -> FALSE");
    CHECK(pRtlIsNameInUnUp(&e_lo, &n_up, TRUE, NULL) == TRUE, "UnUpcasedExpression matches lowercase expr");
    CHECK(pRtlIsNameInExpr(&e_lo, &n_sm, FALSE, NULL) == TRUE, "case-sensitive match");
    CHECK(pRtlIsNameInExpr(&e_lo, &n_up, FALSE, NULL) == FALSE, "case-sensitive mismatch");

    WCHAR p[MAX_PATH];
    mk_path(p, MAX_PATH, L"nfp10.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp10");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE buf[128] = {};
        IOSB_ io = {};
        io.Information = 0;
        NTSTATUS_ st14 = pNtQueryVolInfo(h, &io, buf, 14, 5 /* FileFsAttributeInformation */);
        CHECK(st14 == (NTSTATUS_)0xC0000004 && io.Information == 0,
              "len=14 got st=%#lx info=%lu", (unsigned long)st14, (unsigned long)io.Information);
        io.Information = 0;
        NTSTATUS_ st16 = pNtQueryVolInfo(h, &io, buf, 16, 5);
        CHECK(st16 == (NTSTATUS_)0x80000005 && io.Information == 16,
              "len=16 got st=%#lx info=%lu", (unsigned long)st16, (unsigned long)io.Information);
        io.Information = 0;
        NTSTATUS_ st_ok = pNtQueryVolInfo(h, &io, buf, sizeof buf, 5);
        CHECK(st_ok == 0 && *(ULONG *)(buf + 8) == 8 && memcmp(buf + 12, L"NTFS", 8) == 0,
              "len=128 st=%#lx", (unsigned long)st_ok);
        CloseHandle(h);
        DeleteFileW(p);
    }
}

/* NFP-14: NtQueryInformationProcess(ProcessCommandLineInformation=60) trailing NUL */
static void test_nfp14_proc_cmdline_nul(void)
{
    ULONG rl0 = 0, rlh = 0, rlm2 = 0, rlok = 0;
    BYTE buf[4096];
    memset(buf, 0xCC, sizeof buf);
    NTSTATUS_ s0 = pNtQueryInfoProc(GetCurrentProcess(), 60, NULL, 0, &rl0);
    CHECK(s0 == (NTSTATUS_)0xC0000004 && rl0 >= sizeof(US_) + 2, "cls60 len=0 st=%#lx rl=%lu",
          (unsigned long)s0, (unsigned long)rl0);
    NTSTATUS_ sh = pNtQueryInfoProc(GetCurrentProcess(), 60, buf, sizeof(US_), &rlh);
    CHECK(sh == (NTSTATUS_)0xC0000004 && rlh == rl0, "cls60 len=hdr st=%#lx", (unsigned long)sh);
    NTSTATUS_ sm2 = pNtQueryInfoProc(GetCurrentProcess(), 60, buf, rl0 - 2, &rlm2);
    CHECK(sm2 == (NTSTATUS_)0xC0000004 && rlm2 == rl0, "cls60 len=rl-2 st=%#lx", (unsigned long)sm2);
    CHECK(rl0 <= sizeof buf, "buf big enough");
    if (rl0 <= sizeof buf) {
        NTSTATUS_ sok = pNtQueryInfoProc(GetCurrentProcess(), 60, buf, rl0, &rlok);
        US_ *us = (US_ *)buf;
        CHECK(sok == 0 && rlok == rl0, "cls60 ok st=%#lx", (unsigned long)sok);
        CHECK(us->MaximumLength == us->Length + 2, "cls60 gap=%u want=2", (unsigned)(us->MaximumLength - us->Length));
        CHECK(us->Buffer && us->Buffer[us->Length / 2] == 0, "cls60 trailing NUL");
    }
}

/* Review finding #1: concurrent ThreadNameInformation / SetThreadDescription updates on the same thread */
static DWORD WINAPI desc_racer(void *arg)
{
    HANDLE th = (HANDLE)arg;
    WCHAR emb1[5] = { L'X', 0, L'Y', 0, L'Z' };
    WCHAR emb2[4] = { L'P', 0, L'Q', L'R' };
    US_ u1 = { 10, 10, emb1 };
    US_ u2 = { 8, 8, emb2 };
    for (int i = 0; i < 400; i++) {
        pNtSetInfoThread(th, 38, (i & 1) ? &u1 : &u2, sizeof u1);
        if (pSetThreadDesc) pSetThreadDesc(th, (i & 1) ? L"racer_long_name_0123456789" : L"r");
    }
    return 0;
}

/* NFP-19: ThreadNameInformation(38) preserves embedded NULs */
static void test_nfp19_thread_name_embedded_nul(void)
{
    WCHAR emb_chars[3] = { L'A', 0, L'B' };
    US_ us_in = { 6, 6, emb_chars };
    NTSTATUS_ st = pNtSetInfoThread(GetCurrentThread(), 38, &us_in, sizeof us_in);
    CHECK(st == 0, "NtSetInfoThread(38, embedded NUL) st=%#lx", (unsigned long)st);

    BYTE buf[256] = {};
    ULONG rl = 0;
    st = pNtQueryInfoThread(GetCurrentThread(), 38, buf, sizeof buf, &rl);
    US_ *us_out = (US_ *)buf;
    CHECK(st == 0 && us_out->Length == 6 && us_out->MaximumLength == 6,
          "NtQueryInfoThread(38) st=%#lx len=%u max=%u", (unsigned long)st,
          (unsigned)us_out->Length, (unsigned)us_out->MaximumLength);
    CHECK(us_out->Buffer && us_out->Buffer[0] == L'A' && us_out->Buffer[1] == 0 && us_out->Buffer[2] == L'B',
          "embedded NUL preserved in ThreadNameInformation");

    if (pGetThreadDesc) {
        WCHAR *desc = NULL;
        HRESULT hr = pGetThreadDesc(GetCurrentThread(), &desc);
        CHECK(SUCCEEDED(hr) && desc && desc[0] == L'A' && desc[1] == 0 && desc[2] == L'B' && desc[3] == 0,
              "GetThreadDescription preserves embedded NUL hr=%#lx", (unsigned long)hr);
        if (desc) LocalFree(desc);
    }

    /* Concurrent SetThreadDescription / NtSetInformationThread(38) stress on same thread (no UAF) */
    HANDLE self_real = NULL;
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_real,
                        THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION, FALSE, 0)) {
        HANDLE t1 = CreateThread(NULL, 0, desc_racer, self_real, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, desc_racer, self_real, 0, NULL);
        for (int i = 0; i < 400; i++) {
            pNtSetInfoThread(GetCurrentThread(), 38, &us_in, sizeof us_in);
            pNtQueryInfoThread(GetCurrentThread(), 38, buf, sizeof buf, &rl);
        }
        if (t1) { WaitForSingleObject(t1, 10000); CloseHandle(t1); }
        if (t2) { WaitForSingleObject(t2, 10000); CloseHandle(t2); }
        CloseHandle(self_real);
    }

    if (pSetThreadDesc) pSetThreadDesc(GetCurrentThread(), L"");
}

/* NFP-36: CreatePipe SetFilePointer(FILE_CURRENT,0) and 0-byte EOF / broken-pipe */
static void test_nfp36_anon_pipe_io_seek(void)
{
    HANDLE ar = NULL, aw = NULL;
    CHECK(CreatePipe(&ar, &aw, NULL, 0), "CreatePipe 1");
    if (ar && aw) {
        DWORD nw = 99;
        CHECK(WriteFile(aw, "", 0, &nw, NULL) && nw == 0, "0-byte write on open pipe");

        SetLastError(0);
        DWORD fp = SetFilePointer(ar, 0, NULL, FILE_CURRENT);
        CHECK(fp == 0 && GetLastError() == 0, "SetFilePointer(pipe, 0, NULL, FILE_CURRENT) got=%lu err=%lu",
              (unsigned long)fp, (unsigned long)GetLastError());

        LARGE_INTEGER z = {}, np = {};
        np.QuadPart = -1;
        SetLastError(0);
        CHECK(SetFilePointerEx(ar, z, &np, FILE_CURRENT) && np.QuadPart == 0,
              "SetFilePointerEx(pipe, 0, FILE_CURRENT) np=%lld", (long long)np.QuadPart);

        CHECK(WriteFile(aw, "HI", 2, &nw, NULL) && nw == 2, "write HI");
        CloseHandle(aw);

        char b[8] = {};
        DWORD nr = 0;
        CHECK(ReadFile(ar, b, 2, &nr, NULL) && nr == 2 && memcmp(b, "HI", 2) == 0, "read HI");

        SetLastError(0);
        CHECK(!ReadFile(ar, b, 2, &nr, NULL) && GetLastError() == ERROR_BROKEN_PIPE && nr == 0,
              "non-0 read at EOF -> 109");

        SetLastError(0);
        nr = 99;
        CHECK(!ReadFile(ar, b, 0, &nr, NULL) && GetLastError() == ERROR_BROKEN_PIPE && nr == 0,
              "0-byte read at EOF -> 109");
        CloseHandle(ar);
    }

    HANDLE ar2 = NULL, aw2 = NULL;
    CHECK(CreatePipe(&ar2, &aw2, NULL, 0), "CreatePipe 2");
    if (ar2 && aw2) {
        CloseHandle(ar2);
        DWORD nw = 99;
        SetLastError(0);
        CHECK(!WriteFile(aw2, "X", 1, &nw, NULL) && GetLastError() == ERROR_NO_DATA && nw == 0,
              "1-byte write after reader close -> 232");
        SetLastError(0);
        nw = 99;
        CHECK(!WriteFile(aw2, "", 0, &nw, NULL) && GetLastError() == ERROR_NO_DATA && nw == 0,
              "0-byte write after reader close -> 232");
        CloseHandle(aw2);
    }

    /* Review finding #2: invalid-handle precedence before method/newpos probe + named-pipe (FILE_CURRENT, 0) */
    {
        SetLastError(0);
        CHECK(SetFilePointer(INVALID_HANDLE_VALUE, 0, NULL, 99) == INVALID_SET_FILE_POINTER &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "SetFilePointer(INVALID_HANDLE_VALUE, method=99) -> ERROR_INVALID_HANDLE");
        LARGE_INTEGER z = {};
        SetLastError(0);
        CHECK(!SetFilePointerEx(INVALID_HANDLE_VALUE, z, (PLARGE_INTEGER)(uintptr_t)0x1, FILE_BEGIN) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "SetFilePointerEx(INVALID_HANDLE_VALUE, bad newpos) -> ERROR_INVALID_HANDLE");

        WCHAR pname[128];
        _snwprintf(pname, 128, L"\\\\.\\pipe\\s123w5_fp_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE np = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT,
                                     1, 4096, 4096, 0, NULL);
        CHECK(np != INVALID_HANDLE_VALUE, "CreateNamedPipe for seek check");
        if (np != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            CHECK(SetFilePointer(np, 0, NULL, FILE_CURRENT) == 0 && GetLastError() == 0,
                  "SetFilePointer(named pipe, 0, NULL, FILE_CURRENT) -> 0/0");
            LARGE_INTEGER out = {};
            out.QuadPart = -1;
            SetLastError(0);
            CHECK(SetFilePointerEx(np, z, &out, FILE_CURRENT) && out.QuadPart == 0,
                  "SetFilePointerEx(named pipe, 0, FILE_CURRENT) -> 0");
            CloseHandle(np);
        }
    }
}

/* NFP-39: DuplicateHandle / NtDuplicateObject(DUPLICATE_CLOSE_SOURCE) on protected handle */
static void test_nfp39_dup_close_protected(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");
    if (!ev) return;

    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "protect ev");

    SetLastError(0);
    CHECK(!CloseHandle(ev) && GetLastError() == ERROR_INVALID_HANDLE, "CloseHandle(protected) -> FALSE/6");
    CHECK(pNtClose(ev) == (NTSTATUS_)0xC0000235, "NtClose(protected) -> C0000235");

    HANDLE dup = NULL;
    SetLastError(0);
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE,
                          DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && dup && dup != ev,
          "DuplicateHandle(CLOSE_SOURCE, &dup) succeeds");
    if (dup) CloseHandle(dup);

    SetLastError(0);
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE) &&
          GetLastError() == 0, "DuplicateHandle(NULL, NULL, CLOSE_SOURCE) on protected -> TRUE/0");

    NTSTATUS_ st = pNtDupObj(GetCurrentProcess(), ev, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
    CHECK(st == 0, "NtDuplicateObject(NULL, NULL, CLOSE_SOURCE) on protected -> 0, got=%#lx", (unsigned long)st);

    DWORD fl = 0;
    CHECK(GetHandleInformation(ev, &fl) && (fl & HANDLE_FLAG_PROTECT_FROM_CLOSE), "ev still alive & protected");
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "unprotect ev");
    CHECK(CloseHandle(ev), "close ev");
}

/* NFP-51: LockFileEx ignores unknown dwFlags bit (4) */
static void test_nfp51_lockfileex_unknown_flags(void)
{
    WCHAR p[MAX_PATH];
    mk_path(p, MAX_PATH, L"nfp51.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create nfp51");
    if (h == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ov = {};
    SetLastError(0);
    CHECK(!LockFileEx(h, 0, 1, 10, 0, &ov) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LockFileEx(dwReserved=1) -> 87");

    SetLastError(0);
    CHECK(LockFileEx(h, 4u | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov),
          "LockFileEx(dwFlags=4|FAIL_IMMEDIATELY) succeeds");
    CHECK(UnlockFileEx(h, 0, 10, 0, &ov), "UnlockFileEx");

    CloseHandle(h);
    DeleteFileW(p);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    pNtSetInfoFile     = (void *)GetProcAddress(nt, "NtSetInformationFile");
    pNtQueryInfoFile   = (void *)GetProcAddress(nt, "NtQueryInformationFile");
    pNtQueryAttrs      = (void *)GetProcAddress(nt, "NtQueryAttributesFile");
    pNtQueryFullAttrs  = (void *)GetProcAddress(nt, "NtQueryFullAttributesFile");
    pNtQueryByName     = (void *)GetProcAddress(nt, "NtQueryInformationByName");
    pNtDeleteFile      = (void *)GetProcAddress(nt, "NtDeleteFile");
    pNtQueryDirEx      = (void *)GetProcAddress(nt, "NtQueryDirectoryFileEx");
    pNtQueryVolInfo    = (void *)GetProcAddress(nt, "NtQueryVolumeInformationFile");
    pNtQueryInfoProc   = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtQueryInfoThread = (void *)GetProcAddress(nt, "NtQueryInformationThread");
    pNtSetInfoThread   = (void *)GetProcAddress(nt, "NtSetInformationThread");
    pNtDupObj          = (void *)GetProcAddress(nt, "NtDuplicateObject");
    pNtClose           = (void *)GetProcAddress(nt, "NtClose");
    pRtlIsNameInExpr   = (void *)GetProcAddress(nt, "RtlIsNameInExpression");
    pRtlIsNameInUnUp   = (void *)GetProcAddress(nt, "RtlIsNameInUnUpcasedExpression");
    pSetThreadDesc     = (void *)GetProcAddress(k32, "SetThreadDescription");
    pGetThreadDesc     = (void *)GetProcAddress(k32, "GetThreadDescription");

    WCHAR tmp[MAX_PATH];
    GetTempPathW(200, tmp);
    _snwprintf(g_dir, MAX_PATH, L"%lss123w5_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    test_nfp03_filebasic_freeze();
    test_nfp57_setfiletime_freeze();
    test_nfp05_58_alloc_cluster();
    test_nfp07_trailing_and_root_delete();
    test_nfp09_qdirex_no_cursor_update();
    test_nfp10_expr_and_fsattr();
    test_nfp14_proc_cmdline_nul();
    test_nfp19_thread_name_embedded_nul();
    test_nfp36_anon_pipe_io_seek();
    test_nfp39_dup_close_protected();
    test_nfp51_lockfileex_unknown_flags();

    RemoveDirectoryW(g_dir);
    if (fails) { printf("TEST_S123_W5_NT_FILE_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_S123_W5_NT_FILE_1440 OK\n");
    return 0;
}
