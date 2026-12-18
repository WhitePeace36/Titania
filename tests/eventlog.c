/* The classic event log (src/eventlog.cpp): RegisterEventSource/ReportEvent/DeregisterEventSource,
 * OpenEventLog/ReadEventLog/GetNumberOfEventLogRecords/GetOldestEventLogRecord/ClearEventLog/CloseEventLog.
 * Error orders follow Wine's advapi32 eventlog tests (which record Windows' answers).
 *   eventlog.exe              everything; starts "eventlog.exe child" to read and write from another process
 *   eventlog.exe child        reports one event to TTLog through TTSrc and checks the parent's records */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winevt.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static const char *KEY = "SYSTEM\\CurrentControlSet\\Services\\EventLog\\TTLog";

/* one record (ReadEventLog fills the buffer with as many as fit: ask for the first one's size, then read that) */
static EVENTLOGRECORD *read_one(HANDLE h, DWORD flags, DWORD off, BOOL ansi)
{
    static BYTE buf[4096];
    DWORD rd = 0, need = 0;
    BOOL ok = ansi ? ReadEventLogA(h, flags, off, buf, sizeof(EVENTLOGRECORD), &rd, &need) : ReadEventLogW(h, flags, off, buf, sizeof(EVENTLOGRECORD), &rd, &need);
    if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || need > sizeof buf) return NULL;
    ok = ansi ? ReadEventLogA(h, flags, off, buf, need, &rd, &need) : ReadEventLogW(h, flags, off, buf, need, &rd, &need);
    return ok && rd >= sizeof(EVENTLOGRECORD) ? (EVENTLOGRECORD *)buf : NULL;
}

static void test_errors(void)
{
    DWORD n = 0xdeadbeef;
    /* CloseEventLog/DeregisterEventSource on nothing */
    SetLastError(0xdeadbeef);
    CHECK(!CloseEventLog(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!DeregisterEventSource((HANDLE)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    /* OpenEventLog: no name; a remote server */
    SetLastError(0xdeadbeef);
    CHECK(OpenEventLogA(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(OpenEventLogA("IDontExist", NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(OpenEventLogA("IDontExist", "deadbeef") == NULL && GetLastError() == RPC_S_SERVER_UNAVAILABLE);
    SetLastError(0xdeadbeef);
    CHECK(RegisterEventSourceW(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    /* an unknown log opens Application; empty server and this computer are local */
    HANDLE h = OpenEventLogA(NULL, "deadbeef");
    CHECK(h != NULL);
    CHECK(CloseEventLog(h));
    SetLastError(0xdeadbeef);
    CHECK(!CloseEventLog(h) && GetLastError() == ERROR_INVALID_HANDLE);   /* twice */
    char me[MAX_COMPUTERNAME_LENGTH + 3] = "\\\\"; DWORD ml = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameA(me + 2, &ml);
    h = OpenEventLogA("", "Application"); CHECK(h != NULL); CloseEventLog(h);
    h = OpenEventLogA(me, "Application"); CHECK(h != NULL); CloseEventLog(h);
    /* counts: the handle, then the pointer (Win11 26100); outputs untouched */
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(NULL, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(NULL, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!ClearEventLogA(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ReadEventLog: the handle before flags and pointers (Win11 26100); read/needed untouched */
    BYTE buf[sizeof(EVENTLOGRECORD)];
    DWORD rd = 0xdeadbeef, need = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, 0, 0, NULL, 0, &rd, &need) && GetLastError() == ERROR_INVALID_HANDLE && rd == 0xdeadbeef && need == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, NULL, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogW(NULL, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, buf, sizeof buf, NULL, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, buf, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    h = OpenEventLogA(NULL, "Application");
    static const DWORD bad[] = { 0, EVENTLOG_SEQUENTIAL_READ, EVENTLOG_SEEK_READ, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ | EVENTLOG_BACKWARDS_READ,
                                 EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ | EVENTLOG_BACKWARDS_READ, EVENTLOG_SEEK_READ | EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ };
    for (int i = 0; i < 6; i++) {
        SetLastError(0xdeadbeef);
        CHECK(!ReadEventLogA(h, bad[i], 0, buf, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* ReportEvent: strings or data missing; a malformed SID */
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 2, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 8, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    BYTE badsid[8] = { 9, 1 };
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, badsid, 0, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_SID);
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventW((HANDLE)0x1234, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseEventLog(h);
}

static const char *one[] = { "First string" };
static const char *two[] = { "First string", "Second string" };

static void test_readwrite(void)
{
    HKEY k, s;
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, KEY, &k) == 0);
    CHECK(RegCreateKeyA(k, "TTSrc", &s) == 0); RegCloseKey(s);
    RegCloseKey(k);
    /* start from an empty TTLog (the prefix may hold an earlier run's records) */
    HANDLE h = OpenEventLogA(NULL, "TTLog");
    CHECK(h != NULL);
    CHECK(ClearEventLogA(h, NULL));
    DWORD n = 0xdeadbeef, base = 0;
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 0);
    CHECK(GetOldestEventLogRecord(h, &n) && n == 0);   /* empty: no oldest record */
    DWORD rd, need; BYTE b0[64];
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, b0, sizeof b0, &rd, &need) && GetLastError() == ERROR_HANDLE_EOF);
    CloseEventLog(h);

    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid;
    CHECK(CreateWellKnownSid(WinInteractiveSid, NULL, sid, &sl));
    /* records through RegisterEventSource of the source (goes to TTLog), of the log, and OpenEventLog */
    HANDLE r1 = RegisterEventSourceA(NULL, "TTSrc"), r2 = RegisterEventSourceW(NULL, L"TTLog"), o = OpenEventLogA("", "ttlog");
    CHECK(r1 && r2 && o);
    BYTE data[5] = { 1, 2, 3, 4, 5 };
    const WCHAR *w[] = { L"W\x00e4rme", L"" };
    CHECK(ReportEventA(r1, EVENTLOG_WARNING_TYPE, 3, 0xC0000101, NULL, 1, 0, one, NULL));
    CHECK(ReportEventW(r2, EVENTLOG_ERROR_TYPE, 4, 102, sid, 2, sizeof data, w, data));
    CHECK(ReportEventA(o, 0x20 /* unknown type: EVENTLOG_SUCCESS */, 0, 103, NULL, 2, 0, two, NULL));
    CHECK(GetNumberOfEventLogRecords(o, &n) && n == 3);
    CHECK(GetOldestEventLogRecord(r1, &base) && base >= 1);
    /* too small: nothing read, the size needed */
    rd = need = 0xdeadbeef;
    BYTE small[sizeof(EVENTLOGRECORD)];
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogW(o, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, small, sizeof small, &rd, &need) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && rd == 0 && need > sizeof(EVENTLOGRECORD));
    BYTE *big = malloc(need);
    DWORD want = need;
    CHECK(ReadEventLogW(o, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, big, want, &rd, &need) && rd == want && need == 0);
    EVENTLOGRECORD *e = (EVENTLOGRECORD *)big;
    CHECK(e->Length == want && e->Reserved == 0x654c664c && e->RecordNumber == base && e->EventID == 0xC0000101 &&
          e->EventType == EVENTLOG_WARNING_TYPE && e->EventCategory == 3 && e->NumStrings == 1 && e->UserSidLength == 0 && e->DataLength == 0);
    CHECK(!wcscmp((WCHAR *)(e + 1), L"TTSrc"));
    CHECK(!wcscmp((WCHAR *)(big + e->StringOffset), L"First string"));
    CHECK(*(DWORD *)(big + e->Length - 4) == e->Length);   /* the closing length */
    CHECK(e->TimeGenerated && e->TimeWritten >= e->TimeGenerated);
    free(big);
    /* the second (W, SID, data) */
    e = read_one(o, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE);
    CHECK(e && e->RecordNumber == base + 1 && e->EventType == EVENTLOG_ERROR_TYPE && e->NumStrings == 2);
    if (e) {
        BYTE *p = (BYTE *)e;
        CHECK(!wcscmp((WCHAR *)(e + 1), L"TTLog"));
        CHECK(e->UserSidLength == GetLengthSid(sid) && EqualSid(p + e->UserSidOffset, sid) && e->UserSidOffset % 4 == 0);
        CHECK(!wcscmp((WCHAR *)(p + e->StringOffset), L"W\x00e4rme") && ((WCHAR *)(p + e->StringOffset))[6] == 0);
        CHECK(e->DataLength == 5 && !memcmp(p + e->DataOffset, data, 5));
        CHECK(e->Length % 4 == 0);
    }
    /* the third: A view (ANSI strings), the unknown type stored as EVENTLOG_SUCCESS */
    e = read_one(o, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, TRUE);
    CHECK(e && e->RecordNumber == base + 2 && e->EventType == EVENTLOG_SUCCESS && e->NumStrings == 2);
    if (e) {
        char *p = (char *)e;
        CHECK(!strcmp((char *)(e + 1), "ttlog"));   /* the name as the caller gave it */
        CHECK(!strcmp(p + e->StringOffset, "First string") && !strcmp(p + e->StringOffset + 13, "Second string"));
    }
    SetLastError(0xdeadbeef);
    CHECK(!read_one(o, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE) && GetLastError() == ERROR_HANDLE_EOF);
    /* backwards from the newest, on a fresh handle; several records in one buffer */
    HANDLE o2 = OpenEventLogW(NULL, L"TTLog");
    e = read_one(o2, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, FALSE);
    CHECK(e && e->RecordNumber == base + 2);
    BYTE all[4096];
    CHECK(ReadEventLogW(o2, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, all, sizeof all, &rd, &need));
    e = (EVENTLOGRECORD *)all;
    CHECK(e->RecordNumber == base + 1 && rd > e->Length && ((EVENTLOGRECORD *)(all + e->Length))->RecordNumber == base);
    CloseEventLog(o2);
    /* seek: a record by number, and numbers outside the log */
    e = read_one(o, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, base + 1, FALSE);
    CHECK(e && e->EventID == 102);
    SetLastError(0xdeadbeef);
    CHECK(!read_one(o, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, base + 3, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* another process reads them and adds one */
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %lu", exe, base);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    DWORD code = 99;
    WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0);
    CHECK(GetNumberOfEventLogRecords(r1, &n) && n == 4);
    e = read_one(r1, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, base + 3, FALSE);
    CHECK(e && e->EventID == 104 && !wcscmp((WCHAR *)(e + 1), L"TTSrc"));
    /* ClearEventLog with a backup: the file is a valid .evt, an existing one is not replaced; numbering goes on */
    char bk[MAX_PATH]; GetTempPathA(MAX_PATH, bk); strcat(bk, "ttlog-backup.evt");
    DeleteFileA(bk);
    CHECK(ClearEventLogA(o, bk));
    HANDLE f = CreateFileA(bk, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    DWORD hdr[12] = { 0 }; ReadFile(f, hdr, sizeof hdr, &rd, NULL);
    CHECK(rd == 48 && hdr[0] == 48 && hdr[1] == 0x654c664c && hdr[6] == base + 4 && hdr[7] == base && hdr[11] == 48);
    CHECK(GetFileSize(f, NULL) > 48 + 4 * sizeof(EVENTLOGRECORD) + 40);
    CloseHandle(f);
    CHECK(GetNumberOfEventLogRecords(o, &n) && n == 0);
    SetLastError(0xdeadbeef);
    CHECK(!ClearEventLogA(o, bk) && GetLastError() == ERROR_ALREADY_EXISTS);
    DeleteFileA(bk);
    CHECK(ReportEventA(r1, EVENTLOG_INFORMATION_TYPE, 0, 105, NULL, 0, 0, NULL, NULL));
    CHECK(GetOldestEventLogRecord(o, &n) && n == base + 4);
    /* the Application log is another file: TTLog's records are not there */
    HANDLE app = OpenEventLogA(NULL, "Application");
    DWORD before; CHECK(GetNumberOfEventLogRecords(app, &before));
    HANDLE other = RegisterEventSourceA(NULL, "SomeUnknownSource");
    CHECK(ReportEventA(other, EVENTLOG_INFORMATION_TYPE, 0, 7, NULL, 0, 0, NULL, NULL));
    CHECK(GetNumberOfEventLogRecords(app, &n) && n == before + 1);
    CHECK(DeregisterEventSource(other));
    CloseEventLog(app);
    CHECK(DeregisterEventSource(r1) && DeregisterEventSource(r2) && CloseEventLog(o));
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventA(r1, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);   /* after close */
}

/* many threads appending at once: no record lost, numbers distinct */
static DWORD WINAPI writer(void *p)
{
    HANDLE h = RegisterEventSourceA(NULL, "TTSrc");
    for (int i = 0; i < 50; i++) if (!ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 1000 + (DWORD)(INT_PTR)p, NULL, 1, 0, one, NULL)) return 1;
    DeregisterEventSource(h);
    return 0;
}
static void test_concurrent(void)
{
    HANDLE h = OpenEventLogA(NULL, "TTLog");
    CHECK(ClearEventLogA(h, NULL));
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, writer, (void *)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, 20000);
    for (int i = 0; i < 4; i++) { DWORD c = 9; GetExitCodeThread(t[i], &c); CHECK(c == 0); CloseHandle(t[i]); }
    DWORD n = 0, first = 0, seen = 0, prev = 0, ok = 1;
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 200);
    CHECK(GetOldestEventLogRecord(h, &first));
    EVENTLOGRECORD *e;
    while ((e = read_one(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE))) {
        if (seen && e->RecordNumber != prev + 1) ok = 0;
        prev = e->RecordNumber; seen++;
    }
    CHECK(seen == 200 && ok && prev == first + 199);
    CloseEventLog(h);
}

/* the log's file in the prefix, as a Windows path (Z: is the host's root) */
static BOOL log_file(const char *log, const char *ext, char *out, size_t n)
{
    char p[MAX_PATH];
    if (!GetEnvironmentVariableA("TITANIA_PREFIX", p, sizeof p)) return FALSE;
    snprintf(out, n, "Z:%s/eventlog/%s.evt%s", p, log, ext);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    return TRUE;
}
static DWORD file_bytes(const char *path, BYTE *buf, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD rd = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    ReadFile(f, buf, n, &rd, NULL);
    CloseHandle(f);
    return rd;
}
static void put_bytes(const char *path, DWORD at, const void *p, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD w = 0;
    SetFilePointer(f, (LONG)at, NULL, FILE_BEGIN);
    WriteFile(f, p, n, &w, NULL);
    CloseHandle(f);
}
static void make_log(const char *name, DWORD maxsize, DWORD retention, BOOL set)
{
    char k[256]; HKEY key;
    snprintf(k, sizeof k, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\%s", name);
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, k, &key) == 0);
    if (set) {
        RegSetValueExA(key, "MaxSize", 0, REG_DWORD, (BYTE *)&maxsize, 4);
        RegSetValueExA(key, "Retention", 0, REG_DWORD, (BYTE *)&retention, 4);
    }
    RegCloseKey(key);
}

/* damaged and hostile files: every record read is checked, nothing is read outside it (bug: a record whose
 * DataOffset + DataLength wrapped around in 32 bits passed the check and ReadEventLogA read far outside the
 * record), and a damaged header is never wiped: readers fail, a writer keeps it as .evt.corrupt */
static void test_corrupt(void)
{
    char path[MAX_PATH], aside[MAX_PATH];
    if (!log_file("TTCor", "", path, sizeof path) || !log_file("TTCor", ".corrupt", aside, sizeof aside)) { printf("FAIL: TITANIA_PREFIX not set\n"); fails++; return; }
    make_log("TTCor", 0, 0, FALSE);
    HANDLE h = OpenEventLogA(NULL, "TTCor");
    CHECK(h != NULL);
    CHECK(ClearEventLogA(h, NULL));
    BYTE data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    DWORD first = 0, n, rd, need;
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 8, one, data));
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 2, NULL, 1, 8, one, data));
    CHECK(GetOldestEventLogRecord(h, &first));
    static BYTE f[8192];
    DWORD size = file_bytes(path, f, sizeof f);
    CHECK(size > 48 + 2 * sizeof(EVENTLOGRECORD) + 40);
    DWORD start = *(DWORD *)(f + 16), len1 = *(DWORD *)(f + start);
    EVENTLOGRECORD *r2 = (EVENTLOGRECORD *)(f + start + len1);
    CHECK(r2->RecordNumber == first + 1);
    /* a wrapping data range in record 2 */
    EVENTLOGRECORD bad = *r2;
    bad.DataOffset = 0x80000000; bad.DataLength = 0x80000010;
    put_bytes(path, start + len1, &bad, sizeof bad);
    SetLastError(0xdeadbeef);
    CHECK(!read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first + 1, TRUE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    EVENTLOGRECORD *e = read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first, TRUE);
    CHECK(e && e->EventID == 1);   /* the record before it is fine */
    /* the string offset inside the fixed part */
    bad = *r2; bad.StringOffset = 8;
    put_bytes(path, start + len1, &bad, sizeof bad);
    SetLastError(0xdeadbeef);
    CHECK(!read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first + 1, TRUE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    /* a length running past the log, a closing length that does not match, a wrong signature */
    bad = *r2; bad.Length = 0xFFFFFFF0;
    put_bytes(path, start + len1, &bad, sizeof bad);
    BYTE big[256];
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogW(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first + 1, big, sizeof big, &rd, &need) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    put_bytes(path, start + len1, r2, sizeof *r2);
    DWORD wrong = len1 + 4;
    put_bytes(path, start + len1 - 4, &wrong, 4);   /* record 1's closing length */
    SetLastError(0xdeadbeef);
    CHECK(!read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first, FALSE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    put_bytes(path, start + len1 - 4, &len1, 4);
    e = read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first + 1, TRUE);
    CHECK(e && e->EventID == 2 && e->DataLength == 8);   /* repaired: readable again */
    DWORD sig = 0x12345678;
    put_bytes(path, start + len1 + 4, &sig, 4);
    SetLastError(0xdeadbeef);
    CHECK(!read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, first + 1, FALSE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    /* a damaged header: readers fail and leave the file alone (bug: any reader wiped the log) */
    DWORD hsig = 0;
    put_bytes(path, 4, &hsig, 4);
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(h, &n) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    SetLastError(0xdeadbeef);
    CHECK(!read_one(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    CHECK(file_bytes(path, f, sizeof f) == size);
    /* a writer puts it aside and starts a new log */
    DeleteFileA(aside);
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 3, NULL, 0, 0, NULL, NULL));
    CHECK(file_bytes(aside, f, sizeof f) == size);
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 1);
    CHECK(GetOldestEventLogRecord(h, &n) && n == 1);
    /* an end offset past the file */
    DWORD endoff = 0x7FFFFFF0;
    put_bytes(path, 20, &endoff, 4);
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(h, &n) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    CHECK(ClearEventLogA(h, NULL));   /* (a writer: set aside again, then cleared) */
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 0);
    /* an overwritten oldest record (a crash while the front was being reclaimed) under a good header (bug:
     * reads failed and, once the log was full, every ReportEvent failed for good): a writer puts it aside */
    DeleteFileA(aside);
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 4, NULL, 1, 8, one, data));
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 5, NULL, 1, 8, one, data));
    size = file_bytes(path, f, sizeof f);
    start = *(DWORD *)(f + 16);
    DWORD junk = 0x0BADF00D;
    put_bytes(path, start + 8, &junk, 4);   /* the oldest record's number */
    SetLastError(0xdeadbeef);
    CHECK(GetOldestEventLogRecord(h, &n) && !read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, n, FALSE) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT);
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 6, NULL, 0, 0, NULL, NULL));
    CHECK(file_bytes(aside, f, sizeof f) == size);
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 1);
    e = read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, 1, FALSE);
    CHECK(e && e->EventID == 6);
    /* the same with a bad closing length of the oldest record */
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 7, NULL, 0, 0, NULL, NULL));
    DeleteFileA(aside);
    start = 48; file_bytes(path, f, sizeof f);
    DWORD l0 = *(DWORD *)(f + start), wrongl = l0 + 8;
    put_bytes(path, start + l0 - 4, &wrongl, 4);
    CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 8, NULL, 0, 0, NULL, NULL));
    CHECK(file_bytes(aside, f, sizeof f) > 48);
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == 1);
    CloseEventLog(h);
    DeleteFileA(aside);
}

/* MaxSize and Retention from the log's key: the oldest records go when the log is full (bug: the file grew
 * without limit until its DWORD offsets wrapped), unless the retention keeps them */
static void test_limits(void)
{
    char path[MAX_PATH];
    if (!log_file("TTSmall", "", path, sizeof path)) { printf("FAIL: TITANIA_PREFIX not set\n"); fails++; return; }
    make_log("TTSmall", 0x10000, 0, TRUE);
    make_log("TTKeep", 0x10000, 0xFFFFFFFF, TRUE);
    HANDLE h = OpenEventLogA(NULL, "TTSmall");
    CHECK(ClearEventLogA(h, NULL));
    static BYTE data[1000];
    DWORD n = 0, oldest = 0, before = 0;
    CHECK(GetOldestEventLogRecord(h, &n) == TRUE && n == 0);
    GetNumberOfEventLogRecords(h, &before);
    BOOL all = TRUE;
    for (int i = 0; i < 300; i++) { data[0] = (BYTE)i; all &= ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 5000 + i, NULL, 0, sizeof data, NULL, data); }
    CHECK(all);   /* overwritten as needed */
    CHECK(GetNumberOfEventLogRecords(h, &n) && n < 70 && n > 40);
    CHECK(GetOldestEventLogRecord(h, &oldest) && oldest > 200);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    CHECK(GetFileAttributesExA(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow <= 0x10000 + 0x4000 + 0x800);
    /* every record still there reads back, the newest last */
    DWORD seen = 0, last = 0;
    EVENTLOGRECORD *e;
    HANDLE r = OpenEventLogA(NULL, "TTSmall");
    while ((e = read_one(r, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE))) { last = e->EventID; seen++; }
    CHECK(seen == n && last == 5299);
    /* a reader at the end sees what is written after it read (its position is kept) */
    CHECK(ReportEventA(h, EVENTLOG_WARNING_TYPE, 0, 6000, NULL, 0, 0, NULL, NULL));
    e = read_one(r, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, FALSE);
    CHECK(e && e->EventID == 6000);
    CloseEventLog(r);
    CloseEventLog(h);
    /* retention "never overwrite": the full log refuses */
    h = OpenEventLogA(NULL, "TTKeep");
    CHECK(ClearEventLogA(h, NULL));
    DWORD ok = 0, err = 0;
    for (int i = 0; i < 100; i++) { if (ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, i, NULL, 0, sizeof data, NULL, data)) ok++; else { err = GetLastError(); break; } }
    CHECK(ok > 40 && ok < 70 && err == ERROR_LOG_FILE_FULL);
    CHECK(GetNumberOfEventLogRecords(h, &n) && n == ok);
    CHECK(GetOldestEventLogRecord(h, &oldest));
    e = read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, oldest, FALSE);
    CHECK(e && e->EventID == 0);   /* the first is kept */
    CloseEventLog(h);
    /* sizes: a string over 31,839 characters, data over what a record holds */
    h = RegisterEventSourceA(NULL, "TTSrc");
    static WCHAR longs[31841];
    for (int i = 0; i < 31840; i++) longs[i] = L'x';
    const WCHAR *ls[] = { longs };
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, ls, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    longs[31839] = 0;
    CHECK(ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, ls, NULL));
    static BYTE huge[0x40001];
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, sizeof huge, NULL, huge) && GetLastError() == ERROR_INVALID_PARAMETER);
    DeregisterEventSource(h);
    /* the record's real size counts (bug: the source and computer names were guessed at 512 bytes, so a long
     * source name wrote a record over 256 KiB that could not be read back) */
    static WCHAR src[120001];
    for (int i = 0; i < 120000; i++) src[i] = L'S';
    longs[20000] = 0;
    h = RegisterEventSourceW(NULL, src);
    CHECK(h != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, ls, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    DeregisterEventSource(h);
    src[40000] = 0;   /* 80 KB of name and 40 KB of string fit */
    h = RegisterEventSourceW(NULL, src);
    CHECK(h && ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, ls, NULL));
    DeregisterEventSource(h);
}

/* readers while a writer overwrites and reclaims a small log (bug: a reader downgraded its lock to shared and
 * used the header it had read before, which a writer could change in between: spurious
 * ERROR_EVENTLOG_FILE_CORRUPT) */
static volatile LONG race_done;
static DWORD WINAPI race_writer(void *p)
{
    HANDLE h = OpenEventLogA(NULL, "TTSmall");
    static BYTE data[1000];
    DWORD bad = 0;
    for (int i = 0; i < 600 && !bad; i++) if (!ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 7000 + i, NULL, 0, sizeof data, NULL, data)) bad = GetLastError();
    CloseEventLog(h);
    InterlockedExchange(&race_done, 1);
    return bad;
}
static void test_reader_race(void)
{
    HANDLE h = OpenEventLogA(NULL, "TTSmall");
    CHECK(ClearEventLogA(h, NULL));
    race_done = 0;
    HANDLE t = CreateThread(NULL, 0, race_writer, NULL, 0, NULL);
    DWORD corrupt = 0, reads = 0, n;
    static BYTE buf[0x4000];
    while (!race_done) {
        DWORD rd, need;
        if (!GetNumberOfEventLogRecords(h, &n) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT) corrupt++;
        if (!ReadEventLogA(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, buf, sizeof buf, &rd, &need) && GetLastError() == ERROR_EVENTLOG_FILE_CORRUPT) corrupt++;
        CloseEventLog(h);   /* (a new position every time) */
        h = OpenEventLogA(NULL, "TTSmall");
        reads++;
    }
    WaitForSingleObject(t, 30000);
    DWORD c = 9; GetExitCodeThread(t, &c); CloseHandle(t);
    CHECK(c == 0);
    CHECK(corrupt == 0 && reads > 0);
    CloseEventLog(h);
}

static int child(DWORD base)
{
    HANDLE h = RegisterEventSourceA(NULL, "TTSrc");
    if (!h) return 1;
    DWORD n = 0;
    if (!GetNumberOfEventLogRecords(h, &n) || n != 3) return 2;
    EVENTLOGRECORD *e = read_one(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, base + 1, FALSE);
    if (!e || e->EventID != 102 || e->DataLength != 5) return 3;
    if (!ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 104, NULL, 0, 0, NULL, NULL)) return 4;
    DeregisterEventSource(h);
    return 0;
}

/* wevtapi's EvtSubscribe: real channel validation + argument checks */
static void test_evt_subscribe(void)
{
    typedef HANDLE (WINAPI *sub_t)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, HANDLE, void *, void *, DWORD);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef HANDLE (WINAPI *bm_t)(const WCHAR *);
    HMODULE w = LoadLibraryA("wevtapi.dll");
    sub_t sub = w ? (sub_t)(void *)GetProcAddress(w, "EvtSubscribe") : NULL;
    close_t eclose = w ? (close_t)(void *)GetProcAddress(w, "EvtClose") : NULL;
    bm_t cbm = w ? (bm_t)(void *)GetProcAddress(w, "EvtCreateBookmark") : NULL;
    if (!sub || !eclose || !cbm) { printf("FAIL EvtSubscribe/EvtClose/EvtCreateBookmark missing\n"); fails++; return; }
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE h = NULL;
    /* Valid standard channel succeeds (signal event and callback modes) */
    h = sub(NULL, ev, L"Application", L"*", NULL, NULL, NULL, 1 /* EvtSubscribeToFutureEvents */);
    CHECK(h != NULL && eclose(h));
    h = sub(NULL, ev, L"Application", NULL, NULL, NULL, NULL, 2 | 0x1000 | 0x10000);
    CHECK(h != NULL && eclose(h));
    h = sub(NULL, NULL, L"Application", L"*", NULL, NULL, (void *)test_evt_subscribe, 1);
    CHECK(h != NULL && eclose(h));
    /* StartAfterBookmark with a real bookmark handle succeeds */
    HANDLE bm = cbm(NULL);
    CHECK(bm != NULL);
    h = sub(NULL, ev, L"Application", L"*", bm, NULL, NULL, 3 /* EvtSubscribeStartAfterBookmark */);
    CHECK(h != NULL && eclose(h));
    CHECK(eclose(bm));
    /* Nonexistent channel returns ERROR_EVT_CHANNEL_NOT_FOUND (15007) */
    SetLastError(0xdeadbeef);
    CHECK(!sub(NULL, ev, L"TitaniaNoSuchChannel409", L"*", NULL, NULL, NULL, 1) && GetLastError() == 15007);
    SetLastError(0xdeadbeef);
    CHECK(!sub(NULL, ev, L"Bad\\Channel", L"*", NULL, NULL, NULL, 1) && GetLastError() == 15000 /* ERROR_EVT_INVALID_CHANNEL_PATH */);
    SetLastError(0xdeadbeef);   /* both signal event and callback: rejected on Windows */
    CHECK(!sub(NULL, ev, L"Application", L"*", NULL, NULL, (void *)test_evt_subscribe, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);   /* no origin flag */
    CHECK(!sub(NULL, ev, L"Application", L"*", NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);   /* neither an event nor a callback */
    CHECK(!sub(NULL, NULL, L"Application", L"*", NULL, NULL, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);   /* after a bookmark, without one */
    CHECK(!sub(NULL, ev, L"Application", L"*", NULL, NULL, NULL, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);   /* an unknown flag */
    CHECK(!sub(NULL, ev, L"Application", L"*", NULL, NULL, NULL, 1 | 0x100) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(ev);
}

/* Topic 409: Real wevtapi.dll implementation regressions (EAT walk, channels, config persistence,
 * log info/export/clear, query/next/render/bookmark, publishers, pointer probing, ABI layout). */
static int find_eat_export(HMODULE mod, const char *target)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!rva || !sz) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (!strcmp(nm, target)) return 1;
    }
    return 0;
}

static void test_wevtapi(void)
{
    /* ABI layout pins on both x64 and i386 */
    CHECK(sizeof(EVT_VARIANT) == 16);
    CHECK(offsetof(EVT_VARIANT, Count) == 8);
    CHECK(offsetof(EVT_VARIANT, Type) == 12);
    CHECK(sizeof(EVT_RPC_LOGIN) == (sizeof(void *) == 8 ? 40 : 20));

    HMODULE w = LoadLibraryA("wevtapi.dll");
    CHECK(w != NULL);
    if (!w) return;

    /* 1. Synthetic PE IMAGE_EXPORT_DIRECTORY walk + GetProcAddress for all Evt* exports */
    static const char *const kExports[] = {
        "EvtArchiveExportedLog", "EvtCancel", "EvtClearLog", "EvtClose",
        "EvtCreateBookmark", "EvtCreateRenderContext", "EvtExportLog", "EvtFormatMessage",
        "EvtGetChannelConfigProperty", "EvtGetEventInfo", "EvtGetExtendedStatus", "EvtGetLogInfo",
        "EvtGetObjectArrayProperty", "EvtGetObjectArraySize", "EvtGetPublisherMetadataProperty",
        "EvtGetQueryInfo", "EvtNext", "EvtNextChannelPath", "EvtNextPublisherId",
        "EvtOpenChannelConfig", "EvtOpenChannelEnum", "EvtOpenLog", "EvtOpenPublisherEnum",
        "EvtOpenPublisherMetadata", "EvtOpenSession", "EvtQuery", "EvtRender",
        "EvtSaveChannelConfig", "EvtSeek", "EvtSetChannelConfigProperty", "EvtSubscribe",
        "EvtUpdateBookmark"
    };
    for (size_t i = 0; i < sizeof(kExports) / sizeof(kExports[0]); i++) {
        if (!find_eat_export(w, kExports[i])) {
            printf("FAIL wevtapi EAT missing %s\n", kExports[i]);
            fails++;
        }
        if (!GetProcAddress(w, kExports[i])) {
            printf("FAIL wevtapi GetProcAddress missing %s\n", kExports[i]);
            fails++;
        }
    }

    typedef EVT_HANDLE (WINAPI *open_sess_t)(EVT_LOGIN_CLASS, PVOID, DWORD, DWORD);
    typedef BOOL (WINAPI *close_t)(EVT_HANDLE);
    typedef BOOL (WINAPI *cancel_t)(EVT_HANDLE);
    typedef EVT_HANDLE (WINAPI *open_chenum_t)(EVT_HANDLE, DWORD);
    typedef BOOL (WINAPI *next_ch_t)(EVT_HANDLE, DWORD, LPWSTR, PDWORD);
    typedef EVT_HANDLE (WINAPI *open_chcfg_t)(EVT_HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *get_chcfg_t)(EVT_HANDLE, EVT_CHANNEL_CONFIG_PROPERTY_ID, DWORD, DWORD, PEVT_VARIANT, PDWORD);
    typedef BOOL (WINAPI *set_chcfg_t)(EVT_HANDLE, EVT_CHANNEL_CONFIG_PROPERTY_ID, DWORD, PEVT_VARIANT);
    typedef BOOL (WINAPI *save_chcfg_t)(EVT_HANDLE, DWORD);
    typedef EVT_HANDLE (WINAPI *open_log_t)(EVT_HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *get_loginfo_t)(EVT_HANDLE, EVT_LOG_PROPERTY_ID, DWORD, PEVT_VARIANT, PDWORD);
    typedef BOOL (WINAPI *clear_log_t)(EVT_HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *export_log_t)(EVT_HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *archive_log_t)(EVT_HANDLE, LPCWSTR, LCID, DWORD);
    typedef EVT_HANDLE (WINAPI *query_t)(EVT_HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *next_t)(EVT_HANDLE, DWORD, EVT_HANDLE *, DWORD, DWORD, PDWORD);
    typedef BOOL (WINAPI *seek_t)(EVT_HANDLE, LONGLONG, EVT_HANDLE, DWORD, DWORD);
    typedef BOOL (WINAPI *get_qinfo_t)(EVT_HANDLE, EVT_QUERY_PROPERTY_ID, DWORD, PEVT_VARIANT, PDWORD);
    typedef EVT_HANDLE (WINAPI *create_rc_t)(DWORD, LPCWSTR *, DWORD);
    typedef BOOL (WINAPI *render_t)(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    typedef EVT_HANDLE (WINAPI *create_bm_t)(LPCWSTR);
    typedef BOOL (WINAPI *update_bm_t)(EVT_HANDLE, EVT_HANDLE);
    typedef BOOL (WINAPI *get_evinfo_t)(EVT_HANDLE, EVT_EVENT_PROPERTY_ID, DWORD, PEVT_VARIANT, PDWORD);
    typedef BOOL (WINAPI *fmt_msg_t)(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD, PEVT_VARIANT, DWORD, DWORD, LPWSTR, PDWORD);
    typedef DWORD (WINAPI *ext_status_t)(DWORD, LPWSTR, PDWORD);
    typedef EVT_HANDLE (WINAPI *open_pubenum_t)(EVT_HANDLE, DWORD);
    typedef BOOL (WINAPI *next_pub_t)(EVT_HANDLE, DWORD, LPWSTR, PDWORD);
    typedef EVT_HANDLE (WINAPI *open_pubmeta_t)(EVT_HANDLE, LPCWSTR, LPCWSTR, LCID, DWORD);
    typedef BOOL (WINAPI *get_pubmeta_t)(EVT_HANDLE, EVT_PUBLISHER_METADATA_PROPERTY_ID, DWORD, DWORD, PEVT_VARIANT, PDWORD);
    typedef BOOL (WINAPI *get_oasz_t)(EVT_OBJECT_ARRAY_PROPERTY_HANDLE, PDWORD);

#define LOAD_EVT(var, type, name) type var = (type)(void *)GetProcAddress(w, name); CHECK(var != NULL)
    LOAD_EVT(pOpenSess, open_sess_t, "EvtOpenSession");
    LOAD_EVT(pClose, close_t, "EvtClose");
    LOAD_EVT(pCancel, cancel_t, "EvtCancel");
    LOAD_EVT(pOpenChEnum, open_chenum_t, "EvtOpenChannelEnum");
    LOAD_EVT(pNextCh, next_ch_t, "EvtNextChannelPath");
    LOAD_EVT(pOpenChCfg, open_chcfg_t, "EvtOpenChannelConfig");
    LOAD_EVT(pGetChCfg, get_chcfg_t, "EvtGetChannelConfigProperty");
    LOAD_EVT(pSetChCfg, set_chcfg_t, "EvtSetChannelConfigProperty");
    LOAD_EVT(pSaveChCfg, save_chcfg_t, "EvtSaveChannelConfig");
    LOAD_EVT(pOpenLog, open_log_t, "EvtOpenLog");
    LOAD_EVT(pGetLogInfo, get_loginfo_t, "EvtGetLogInfo");
    LOAD_EVT(pClearLog, clear_log_t, "EvtClearLog");
    LOAD_EVT(pExportLog, export_log_t, "EvtExportLog");
    LOAD_EVT(pArchiveLog, archive_log_t, "EvtArchiveExportedLog");
    LOAD_EVT(pQuery, query_t, "EvtQuery");
    LOAD_EVT(pNext, next_t, "EvtNext");
    LOAD_EVT(pSeek, seek_t, "EvtSeek");
    LOAD_EVT(pGetQInfo, get_qinfo_t, "EvtGetQueryInfo");
    LOAD_EVT(pCreateRC, create_rc_t, "EvtCreateRenderContext");
    LOAD_EVT(pRender, render_t, "EvtRender");
    LOAD_EVT(pCreateBM, create_bm_t, "EvtCreateBookmark");
    LOAD_EVT(pUpdateBM, update_bm_t, "EvtUpdateBookmark");
    LOAD_EVT(pGetEvInfo, get_evinfo_t, "EvtGetEventInfo");
    LOAD_EVT(pFmtMsg, fmt_msg_t, "EvtFormatMessage");
    LOAD_EVT(pExtStatus, ext_status_t, "EvtGetExtendedStatus");
    LOAD_EVT(pOpenPubEnum, open_pubenum_t, "EvtOpenPublisherEnum");
    LOAD_EVT(pNextPub, next_pub_t, "EvtNextPublisherId");
    LOAD_EVT(pOpenPubMeta, open_pubmeta_t, "EvtOpenPublisherMetadata");
    LOAD_EVT(pGetPubMeta, get_pubmeta_t, "EvtGetPublisherMetadataProperty");
    LOAD_EVT(pGetOASz, get_oasz_t, "EvtGetObjectArraySize");
#undef LOAD_EVT

    /* 2. EvtOpenSession / EvtCancel / EvtClose / double-close */
    SetLastError(0);
    CHECK(!pClose(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    EVT_HANDLE sess = pOpenSess(EvtRpcLogin, NULL, 0, 0);
    CHECK(sess != NULL);
    CHECK(pCancel(sess));
    CHECK(pClose(sess));
    SetLastError(0);
    CHECK(!pClose(sess) && GetLastError() == ERROR_INVALID_HANDLE);

    EVT_RPC_LOGIN login;
    memset(&login, 0, sizeof login);
    login.Server = (LPWSTR)L"localhost";
    login.Flags = EvtRpcLoginAuthDefault;
    sess = pOpenSess(EvtRpcLogin, &login, 0, 0);
    CHECK(sess != NULL && pClose(sess));
    login.Server = (LPWSTR)L"remote-no-such-host-409.invalid";
    SetLastError(0);
    CHECK(!pOpenSess(EvtRpcLogin, &login, 0, 0) && GetLastError() == RPC_S_SERVER_UNAVAILABLE);
    SetLastError(0);
    CHECK(!pOpenSess((EVT_LOGIN_CLASS)99, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* 3. Register a custom WINEVT channel in HKLM and enumerate via EvtOpenChannelEnum/EvtNextChannelPath */
    HKEY chk = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\TitaniaTest/Operational",
                          0, NULL, 0, KEY_ALL_ACCESS, NULL, &chk, NULL) == ERROR_SUCCESS);
    if (chk) RegCloseKey(chk);

    EVT_HANDLE chenum = pOpenChEnum(NULL, 0);
    CHECK(chenum != NULL);
    int seen_app = 0, seen_sys = 0, seen_sec = 0, seen_setup = 0, seen_custom = 0;
    int first_sized = 0;
    for (;;) {
        DWORD need = 0;
        if (!first_sized) {
            first_sized = 1;
            SetLastError(0);
            CHECK(!pNextCh(chenum, 0, NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 1);
            /* Verify undersized non-zero buffer also does not advance cursor */
            WCHAR tiny[2] = { 0, 0 };
            DWORD need2 = 0;
            SetLastError(0);
            CHECK(!pNextCh(chenum, 1, tiny, &need2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need2 == need);
        }
        WCHAR chbuf[260];
        DWORD used = 0;
        if (!pNextCh(chenum, 260, chbuf, &used)) {
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
            break;
        }
        CHECK(used == wcslen(chbuf) + 1);
        if (!_wcsicmp(chbuf, L"Application")) seen_app = 1;
        else if (!_wcsicmp(chbuf, L"System")) seen_sys = 1;
        else if (!_wcsicmp(chbuf, L"Security")) seen_sec = 1;
        else if (!_wcsicmp(chbuf, L"Setup")) seen_setup = 1;
        else if (!_wcsicmp(chbuf, L"TitaniaTest/Operational")) seen_custom = 1;
    }
    CHECK(seen_app && seen_sys && seen_sec && seen_setup && seen_custom);
    CHECK(pClose(chenum));
    SetLastError(0);
    CHECK(!pClose(chenum) && GetLastError() == ERROR_INVALID_HANDLE);

    /* 4. Channel config get/set/save persistence roundtrip + invalid channel */
    SetLastError(0);
    CHECK(!pOpenChCfg(NULL, L"TitaniaNoSuchChannel409", 0) && GetLastError() == 15007);
    SetLastError(0);
    CHECK(!pOpenChCfg(NULL, L"Bad\\Channel", 0) && GetLastError() == 15000);

    EVT_HANDLE cfg = pOpenChCfg(NULL, L"TitaniaTest/Operational", 0);
    CHECK(cfg != NULL);
    BYTE vbuf[1024];
    PEVT_VARIANT pv = (PEVT_VARIANT)vbuf;
    DWORD used = 0;

    /* Default values + ERROR_INSUFFICIENT_BUFFER sizing on string property */
    CHECK(pGetChCfg(cfg, EvtChannelConfigEnabled, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeBoolean && pv->BooleanVal == TRUE);
    SetLastError(0);
    CHECK(!pGetChCfg(cfg, EvtChannelLoggingConfigLogFilePath, 0, 0, NULL, &used) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > sizeof(EVT_VARIANT));
    CHECK(pGetChCfg(cfg, EvtChannelLoggingConfigLogFilePath, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeString && pv->StringVal != NULL && wcsstr(pv->StringVal, L".evtx") != NULL);

    /* Read-only property rejected, wrong type rejected */
    EVT_VARIANT setv;
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeUInt32;
    setv.UInt32Val = 1;
    SetLastError(0);
    CHECK(!pSetChCfg(cfg, EvtChannelConfigIsolation, 0, &setv) && GetLastError() == ERROR_ACCESS_DENIED);
    setv.Type = EvtVarTypeUInt32;
    setv.UInt32Val = 123;
    SetLastError(0);
    CHECK(!pSetChCfg(cfg, EvtChannelLoggingConfigMaxSize, 0, &setv) && GetLastError() == 15023);

    /* Stage multiple properties and verify not persisted until EvtSaveChannelConfig */
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeBoolean; setv.BooleanVal = FALSE;
    CHECK(pSetChCfg(cfg, EvtChannelConfigEnabled, 0, &setv));
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeUInt64; setv.UInt64Val = 4194304ULL;
    CHECK(pSetChCfg(cfg, EvtChannelLoggingConfigMaxSize, 0, &setv));
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeBoolean; setv.BooleanVal = TRUE;
    CHECK(pSetChCfg(cfg, EvtChannelLoggingConfigRetention, 0, &setv));
    CHECK(pSetChCfg(cfg, EvtChannelLoggingConfigAutoBackup, 0, &setv));
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeString; setv.StringVal = L"%SystemRoot%\\System32\\Winevt\\Logs\\Titania409.evtx";
    CHECK(pSetChCfg(cfg, EvtChannelLoggingConfigLogFilePath, 0, &setv));
    memset(&setv, 0, sizeof setv);
    setv.Type = EvtVarTypeString; setv.StringVal = L"O:BAG:SYD:(A;;0x7;;;SY)";
    CHECK(pSetChCfg(cfg, EvtChannelConfigAccess, 0, &setv));

    EVT_HANDLE cfg_unsaved = pOpenChCfg(NULL, L"TitaniaTest/Operational", 0);
    CHECK(cfg_unsaved != NULL);
    CHECK(pGetChCfg(cfg_unsaved, EvtChannelConfigEnabled, 0, sizeof vbuf, pv, &used) && pv->BooleanVal == TRUE);
    CHECK(pClose(cfg_unsaved));

    /* Save and reopen to verify registry persistence roundtrip */
    CHECK(pSaveChCfg(cfg, 0));
    CHECK(pClose(cfg));

    EVT_HANDLE cfg2 = pOpenChCfg(NULL, L"TitaniaTest/Operational", 0);
    CHECK(cfg2 != NULL);
    CHECK(pGetChCfg(cfg2, EvtChannelConfigEnabled, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeBoolean && pv->BooleanVal == FALSE);
    CHECK(pGetChCfg(cfg2, EvtChannelLoggingConfigMaxSize, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeUInt64 && pv->UInt64Val == 4194304ULL);
    CHECK(pGetChCfg(cfg2, EvtChannelLoggingConfigRetention, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeBoolean && pv->BooleanVal == TRUE);
    CHECK(pGetChCfg(cfg2, EvtChannelLoggingConfigAutoBackup, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeBoolean && pv->BooleanVal == TRUE);
    CHECK(pGetChCfg(cfg2, EvtChannelLoggingConfigLogFilePath, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeString && !wcscmp(pv->StringVal, L"%SystemRoot%\\System32\\Winevt\\Logs\\Titania409.evtx"));
    CHECK(pGetChCfg(cfg2, EvtChannelConfigAccess, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeString && !wcscmp(pv->StringVal, L"O:BAG:SYD:(A;;0x7;;;SY)"));
    CHECK(pClose(cfg2));
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\TitaniaTest/Operational");

    /* 5. EvtOpenLog + EvtGetLogInfo + EvtExportLog + EvtArchiveExportedLog + EvtClearLog */
    EVT_HANDLE logh = pOpenLog(NULL, L"Application", EvtOpenChannelPath);
    CHECK(logh != NULL);
    SetLastError(0);
    CHECK(!pGetLogInfo(logh, EvtLogFileSize, 0, NULL, &used) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == sizeof(EVT_VARIANT));
    CHECK(pGetLogInfo(logh, EvtLogFileSize, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeUInt64 && pv->UInt64Val > 0);
    CHECK(pGetLogInfo(logh, EvtLogNumberOfLogRecords, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeUInt64);
    CHECK(pGetLogInfo(logh, EvtLogCreationTime, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeFileTime && pv->FileTimeVal > 0);
    CHECK(pGetLogInfo(logh, EvtLogLastAccessTime, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeFileTime && pv->FileTimeVal > 0);
    CHECK(pGetLogInfo(logh, EvtLogLastWriteTime, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeFileTime && pv->FileTimeVal > 0);
    CHECK(pGetLogInfo(logh, EvtLogFull, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeBoolean && pv->BooleanVal == FALSE);
    CHECK(pClose(logh));

    WCHAR tmp_dir[MAX_PATH] = { 0 }, exp_path[MAX_PATH] = { 0 }, clr_path[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    swprintf(exp_path, MAX_PATH, L"%stitania_evt_exp_%lu.evtx", tmp_dir, GetCurrentProcessId());
    swprintf(clr_path, MAX_PATH, L"%stitania_evt_clr_%lu.evtx", tmp_dir, GetCurrentProcessId());
    DeleteFileW(exp_path);
    DeleteFileW(clr_path);

    CHECK(pExportLog(NULL, L"Application", L"*", exp_path, EvtExportLogChannelPath));
    SetLastError(0);
    CHECK(!pExportLog(NULL, L"Application", L"*", exp_path, EvtExportLogChannelPath) && GetLastError() == ERROR_FILE_EXISTS);
    EVT_HANDLE flog = pOpenLog(NULL, exp_path, EvtOpenFilePath);
    CHECK(flog != NULL);
    CHECK(pGetLogInfo(flog, EvtLogFileSize, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeUInt64 && pv->UInt64Val == 4096);
    CHECK(pGetLogInfo(flog, EvtLogNumberOfLogRecords, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeUInt64 && pv->UInt64Val == 0);
    CHECK(pClose(flog));
    CHECK(pArchiveLog(NULL, exp_path, 0, 0));
    CHECK(pClearLog(NULL, L"Setup", clr_path, 0));

    /* 6. EvtQuery + EvtNext + EvtGetQueryInfo + EvtCreateRenderContext + EvtCreateBookmark + EvtRender */
    EVT_HANDLE q_empty = pQuery(NULL, L"Setup", L"*", EvtQueryChannelPath | EvtQueryForwardDirection);
    CHECK(q_empty != NULL);
    SetLastError(0);
    CHECK(!pGetQInfo(q_empty, EvtQueryNames, 0, NULL, &used) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > sizeof(EVT_VARIANT));
    CHECK(pGetQInfo(q_empty, EvtQueryNames, sizeof vbuf, pv, &used) &&
          pv->Type == (EvtVarTypeString | EVT_VARIANT_TYPE_ARRAY) && pv->Count == 1 && !wcscmp(pv->StringArr[0], L"Setup"));
    CHECK(pGetQInfo(q_empty, EvtQueryStatuses, sizeof vbuf, pv, &used) &&
          pv->Type == (EvtVarTypeUInt32 | EVT_VARIANT_TYPE_ARRAY) && pv->Count == 1 && pv->UInt32Arr[0] == ERROR_SUCCESS);
    EVT_HANDLE ev_arr[4] = { 0 };
    DWORD ret_cnt = 99;
    SetLastError(0);
    CHECK(!pNext(q_empty, 4, ev_arr, 0, 0, &ret_cnt) && GetLastError() == ERROR_NO_MORE_ITEMS && ret_cnt == 0);
    CHECK(pClose(q_empty));

    /* Query exported .evtx file */
    EVT_HANDLE q_file = pQuery(NULL, exp_path, L"*", EvtQueryFilePath);
    CHECK(q_file != NULL);
    ret_cnt = 99;
    SetLastError(0);
    CHECK(!pNext(q_file, 4, ev_arr, 0, 0, &ret_cnt) && GetLastError() == ERROR_NO_MORE_ITEMS && ret_cnt == 0);
    CHECK(pClose(q_file));
    DeleteFileW(exp_path);
    DeleteFileW(clr_path);

    /* Query classic log TTLog (populated earlier in test_readwrite) to exercise real EvtRender(EventValues/EventXml/Bookmark) */
    EVT_HANDLE q_tt = pQuery(NULL, L"TTLog", L"*", EvtQueryChannelPath | EvtQueryForwardDirection);
    CHECK(q_tt != NULL);
    ret_cnt = 0;
    CHECK(pNext(q_tt, 1, ev_arr, 0, 0, &ret_cnt) && ret_cnt == 1 && ev_arr[0] != NULL);
    if (ret_cnt == 1 && ev_arr[0]) {
        EVT_HANDLE rc_sys = pCreateRC(0, NULL, EvtRenderContextSystem);
        CHECK(rc_sys != NULL);
        DWORD prop_cnt = 0;
        used = 0;
        SetLastError(0);
        CHECK(!pRender(rc_sys, ev_arr[0], EvtRenderEventValues, 0, NULL, &used, &prop_cnt) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && used >= EvtSystemPropertyIdEND * sizeof(EVT_VARIANT));
        BYTE rbuf[2048];
        CHECK(pRender(rc_sys, ev_arr[0], EvtRenderEventValues, sizeof rbuf, rbuf, &used, &prop_cnt) &&
              prop_cnt == EvtSystemPropertyIdEND);
        PEVT_VARIANT sv = (PEVT_VARIANT)rbuf;
        CHECK(sv[EvtSystemChannel].Type == EvtVarTypeString && !wcscmp(sv[EvtSystemChannel].StringVal, L"TTLog"));
        CHECK(sv[EvtSystemEventRecordId].Type == EvtVarTypeUInt64 && sv[EvtSystemEventRecordId].UInt64Val >= 1);
        CHECK(pClose(rc_sys));

        LPCWSTR xpaths[2] = { L"Event/System/Channel", L"Event/System/EventID" };
        EVT_HANDLE rc_val = pCreateRC(2, xpaths, EvtRenderContextValues);
        CHECK(rc_val != NULL);
        CHECK(pRender(rc_val, ev_arr[0], EvtRenderEventValues, sizeof rbuf, rbuf, &used, &prop_cnt) && prop_cnt == 2);
        CHECK(sv[0].Type == EvtVarTypeString && !wcscmp(sv[0].StringVal, L"TTLog"));
        CHECK(sv[1].Type == EvtVarTypeUInt16 && sv[1].UInt16Val > 0);
        CHECK(pClose(rc_val));

        /* Render XML (M1: PropertyCount must be 0; L1: includes <TimeCreated SystemTime=...>) */
        used = 0; prop_cnt = 99;
        SetLastError(0);
        CHECK(!pRender(NULL, ev_arr[0], EvtRenderEventXml, 0, NULL, &used, &prop_cnt) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > 20 && prop_cnt == 0);
        WCHAR xbuf[1024];
        prop_cnt = 99;
        CHECK(pRender(NULL, ev_arr[0], EvtRenderEventXml, sizeof xbuf, xbuf, &used, &prop_cnt) &&
              prop_cnt == 0 && wcsstr(xbuf, L"<Event ") != NULL &&
              wcsstr(xbuf, L"<TimeCreated SystemTime='") != NULL &&
              wcsstr(xbuf, L"<Channel>TTLog</Channel>") != NULL);

        /* M5: XPath precision — @Guid must NOT return STRING, EventData[@Name='ChannelName'] must NOT match Channel */
        LPCWSTR xpaths_m5[5] = {
            L"Event/System/Provider/@Guid",
            L"Event/System/EventID/@Qualifiers",
            L"Event/EventData/Data[@Name='ChannelName']",
            L"Event/System/TimeCreated/@SystemTime",
            L"Event/System/Channel"
        };
        EVT_HANDLE rc_m5 = pCreateRC(5, xpaths_m5, EvtRenderContextValues);
        CHECK(rc_m5 != NULL);
        CHECK(pRender(rc_m5, ev_arr[0], EvtRenderEventValues, sizeof rbuf, rbuf, &used, &prop_cnt) && prop_cnt == 5);
        CHECK(sv[0].Type == EvtVarTypeNull);
        CHECK(sv[1].Type == EvtVarTypeUInt16);
        CHECK(sv[2].Type == EvtVarTypeNull);
        CHECK(sv[3].Type == EvtVarTypeFileTime && sv[3].FileTimeVal > 0);
        CHECK(sv[4].Type == EvtVarTypeString && !wcscmp(sv[4].StringVal, L"TTLog"));
        CHECK(pClose(rc_m5));

        /* EvtGetEventInfo & EvtFormatMessage */
        CHECK(pGetEvInfo(ev_arr[0], EvtEventPath, sizeof vbuf, pv, &used) &&
              pv->Type == EvtVarTypeString && !wcscmp(pv->StringVal, L"TTLog"));
        WCHAR fbuf[128];
        DWORD fused = 0;
        CHECK(pFmtMsg(NULL, ev_arr[0], 0, 0, NULL, EvtFormatMessageChannel, 128, fbuf, &fused) &&
              !wcscmp(fbuf, L"TTLog"));

        /* Bookmark creation, empty render (M1: PropertyCount == 0), EvtUpdateBookmark, updated XML render */
        EVT_HANDLE bm = pCreateBM(NULL);
        CHECK(bm != NULL);
        WCHAR bbuf[512];
        used = 0; prop_cnt = 99;
        SetLastError(0);
        CHECK(!pRender(NULL, bm, EvtRenderBookmark, 0, NULL, &used, &prop_cnt) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && prop_cnt == 0 &&
              used == (wcslen(L"<BookmarkList>\r\n</BookmarkList>") + 1) * sizeof(WCHAR));
        prop_cnt = 99;
        CHECK(pRender(NULL, bm, EvtRenderBookmark, sizeof bbuf, bbuf, &used, &prop_cnt) &&
              prop_cnt == 0 && !wcscmp(bbuf, L"<BookmarkList>\r\n</BookmarkList>"));
        CHECK(pUpdateBM(bm, ev_arr[0]));
        prop_cnt = 99;
        CHECK(pRender(NULL, bm, EvtRenderBookmark, sizeof bbuf, bbuf, &used, &prop_cnt) &&
              prop_cnt == 0 && wcsstr(bbuf, L"Channel='TTLog'") != NULL && wcsstr(bbuf, L"RecordId='") != NULL);
        CHECK(pSeek(q_tt, 0, bm, 0, EvtSeekRelativeToBookmark));
        CHECK(pClose(bm));
        CHECK(pClose(ev_arr[0]));
    }
    CHECK(pClose(q_tt));

    /* Bookmark from XML + malformed XML extended status (Win11 26100 canonical format & ERROR_INVALID_PARAMETER) */
    const WCHAR *bm_xml = L"<BookmarkList><Bookmark Channel='Application' RecordId='42' IsCurrent='true'/></BookmarkList>";
    const WCHAR *bm_canon = L"<BookmarkList>\r\n  <Bookmark Channel='Application' RecordId='42' IsCurrent='true'/>\r\n</BookmarkList>";
    EVT_HANDLE bm2 = pCreateBM(bm_xml);
    CHECK(bm2 != NULL);
    WCHAR bm_out[512];
    DWORD bm_used = 0, bm_pc = 99;
    CHECK(pRender(NULL, bm2, EvtRenderBookmark, sizeof bm_out, bm_out, &bm_used, &bm_pc) && bm_pc == 0 && !wcscmp(bm_out, bm_canon));
    CHECK(pClose(bm2));
    SetLastError(0);
    CHECK(!pCreateBM(L"not valid bookmark xml") && GetLastError() == ERROR_INVALID_PARAMETER);
    WCHAR esbuf[256];
    DWORD esused = 0;
    CHECK(pExtStatus(0, NULL, &esused) == ERROR_INSUFFICIENT_BUFFER && esused > 1);
    CHECK(pExtStatus(256, esbuf, &esused) == ERROR_SUCCESS && esused > 1 && esbuf[0] != 0);

    /* 7. Publishers: EvtOpenPublisherEnum / EvtNextPublisherId / EvtOpenPublisherMetadata / EvtGetPublisherMetadataProperty */
    EVT_HANDLE penum = pOpenPubEnum(NULL, 0);
    CHECK(penum != NULL);
    int seen_evtlog_pub = 0;
    for (;;) {
        WCHAR pbuf[260];
        DWORD pused = 0;
        if (!pNextPub(penum, 260, pbuf, &pused)) {
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
            break;
        }
        if (!_wcsicmp(pbuf, L"Microsoft-Windows-Eventlog")) seen_evtlog_pub = 1;
    }
    CHECK(seen_evtlog_pub);
    CHECK(pClose(penum));

    SetLastError(0);
    CHECK(!pOpenPubMeta(NULL, L"NoSuchPublisher409", NULL, 0, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    EVT_HANDLE pmeta = pOpenPubMeta(NULL, L"Microsoft-Windows-Eventlog", NULL, 0, 0);
    CHECK(pmeta != NULL);
    CHECK(pGetPubMeta(pmeta, EvtPublisherMetadataPublisherGuid, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeGuid && pv->GuidVal != NULL && pv->GuidVal->Data1 == 0xfc65ddd8u);
    CHECK(pGetPubMeta(pmeta, EvtPublisherMetadataChannelReferences, 0, sizeof vbuf, pv, &used) &&
          pv->Type == EvtVarTypeEvtHandle && pv->EvtHandleVal != NULL);
    DWORD oa_sz = 99;
    CHECK(pGetOASz(pv->EvtHandleVal, &oa_sz) && oa_sz == 0);
    CHECK(pClose(pv->EvtHandleVal));
    /* L4: object-array child property ID must be rejected with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!pGetPubMeta(pmeta, EvtPublisherMetadataLevelName, 0, sizeof vbuf, pv, &used) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pClose(pmeta));

    /* 8. Review regressions (H2, H3, H4, M4):
     *    - M4: '.' and '..' segments & surrounding whitespace rejected with ERROR_EVT_INVALID_CHANNEL_PATH
     *    - H2: truncated / bad-CRC32 .evtx rejected with ERROR_EVT_INVALID_EVENT_DATA (15005)
     *    - H3: EvtSeek signed 64-bit overflow clamp/strict & real EvtSeekRelativeToBookmark positioning
     *    - H4: EvtClearLog clears live classic .evt records visible to EvtGetLogInfo & EvtQuery */
    SetLastError(0); CHECK(!pOpenChCfg(NULL, L".", 0) && GetLastError() == 15000);
    SetLastError(0); CHECK(!pOpenChCfg(NULL, L"..", 0) && GetLastError() == 15000);
    SetLastError(0); CHECK(!pOpenChCfg(NULL, L"../Publishers", 0) && GetLastError() == 15000);
    SetLastError(0); CHECK(!pOpenChCfg(NULL, L"Foo/..", 0) && GetLastError() == 15000);
    SetLastError(0); CHECK(!pOpenChCfg(NULL, L" Application ", 0) && GetLastError() == 15000);

    {
        WCHAR bad_evtx[MAX_PATH] = { 0 };
        swprintf(bad_evtx, MAX_PATH, L"%stitania_bad_%lu.evtx", tmp_dir, GetCurrentProcessId());
        DeleteFileW(bad_evtx);
        /* Truncated 128-byte ElfFile header */
        HANDLE fh = CreateFileW(bad_evtx, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) {
            BYTE junk[4096];
            memset(junk, 0, sizeof junk);
            memcpy(junk, "ElfFile\0", 8);
            DWORD wr = 0;
            CHECK(WriteFile(fh, junk, 128, &wr, NULL) && wr == 128);
            CloseHandle(fh);
            SetLastError(0);
            CHECK(!pOpenLog(NULL, bad_evtx, EvtOpenFilePath) && GetLastError() == 15005);
            /* Full 4096-byte file with valid magic/sizes but corrupted CRC32 */
            fh = CreateFileW(bad_evtx, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(fh != INVALID_HANDLE_VALUE);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD hdr_sz = 128;
                WORD blk_sz = 4096;
                DWORD bad_crc = 0xDEADBEEFu;
                memcpy(junk + 32, &hdr_sz, 4);
                memcpy(junk + 40, &blk_sz, 2);
                memcpy(junk + 124, &bad_crc, 4);
                CHECK(WriteFile(fh, junk, 4096, &wr, NULL) && wr == 4096);
                CloseHandle(fh);
                SetLastError(0);
                CHECK(!pOpenLog(NULL, bad_evtx, EvtOpenFilePath) && GetLastError() == 15005);
            }
            DeleteFileW(bad_evtx);
        }
    }

    {
        /* Create a fresh classic channel with 3 records to test H3 (EvtSeek bookmark & overflow) + H4 (EvtClearLog) */
        make_log("TTClear409", 0x10000, 0, TRUE);
        HANDLE ch = OpenEventLogA(NULL, "TTClear409");
        CHECK(ch != NULL && ClearEventLogA(ch, NULL));
        CHECK(ReportEventA(ch, EVENTLOG_INFORMATION_TYPE, 0, 4101, NULL, 0, 0, NULL, NULL));
        CHECK(ReportEventA(ch, EVENTLOG_WARNING_TYPE, 0, 4102, NULL, 0, 0, NULL, NULL));
        CHECK(ReportEventA(ch, EVENTLOG_ERROR_TYPE, 0, 4103, NULL, 0, 0, NULL, NULL));
        CloseEventLog(ch);

        EVT_HANDLE lh = pOpenLog(NULL, L"TTClear409", EvtOpenChannelPath);
        CHECK(lh != NULL);
        CHECK(pGetLogInfo(lh, EvtLogNumberOfLogRecords, sizeof vbuf, pv, &used) &&
              pv->Type == EvtVarTypeUInt64 && pv->UInt64Val == 3);

        EVT_HANDLE q3 = pQuery(NULL, L"TTClear409", L"*", EvtQueryChannelPath | EvtQueryForwardDirection);
        CHECK(q3 != NULL);
        EVT_HANDLE e3[3] = { 0 };
        DWORD r3 = 0;
        CHECK(pNext(q3, 3, e3, 0, 0, &r3) && r3 == 3);
        if (r3 == 3) {
            /* Bookmark event #2 (EventID 4102) and verify EvtSeekRelativeToBookmark lands on #2, not #1 */
            EVT_HANDLE rc1 = pCreateRC(0, NULL, EvtRenderContextSystem);
            BYTE rbuf2[2048];
            PEVT_VARIANT sv2 = (PEVT_VARIANT)rbuf2;
            DWORD pc2 = 0, u2 = 0;
            CHECK(pRender(rc1, e3[0], EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2));
            UINT64 rec0 = sv2[EvtSystemEventRecordId].UInt64Val;
            CHECK(pRender(rc1, e3[1], EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2));
            UINT64 rec1 = sv2[EvtSystemEventRecordId].UInt64Val;
            CHECK(pRender(rc1, e3[2], EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2));
            UINT64 rec2 = sv2[EvtSystemEventRecordId].UInt64Val;
            CHECK(rec0 < rec1 && rec1 < rec2);

            EVT_HANDLE bm_mid = pCreateBM(NULL);
            CHECK(bm_mid != NULL && pUpdateBM(bm_mid, e3[1]));
            /* Seek to bookmark + 0 -> next event must be rec1 */
            CHECK(pSeek(q3, 0, bm_mid, 0, EvtSeekRelativeToBookmark));
            EVT_HANDLE got = NULL;
            DWORD rgot = 0;
            CHECK(pNext(q3, 1, &got, 0, 0, &rgot) && rgot == 1);
            if (got) {
                CHECK(pRender(rc1, got, EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2) &&
                      sv2[EvtSystemEventRecordId].UInt64Val == rec1);
                CHECK(pClose(got));
            }
            /* Seek to bookmark + 1 -> next event must be rec2 */
            CHECK(pSeek(q3, 1, bm_mid, 0, EvtSeekRelativeToBookmark));
            got = NULL; rgot = 0;
            CHECK(pNext(q3, 1, &got, 0, 0, &rgot) && rgot == 1);
            if (got) {
                CHECK(pRender(rc1, got, EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2) &&
                      sv2[EvtSystemEventRecordId].UInt64Val == rec2);
                CHECK(pClose(got));
            }
            /* Seek INT64_MAX / INT64_MIN overflow tests (strict & non-strict) */
            SetLastError(0);
            CHECK(!pSeek(q3, INT64_MAX, NULL, 0, EvtSeekRelativeToLast | EvtSeekStrict) && GetLastError() == 15012);
            SetLastError(0);
            CHECK(!pSeek(q3, INT64_MIN, NULL, 0, EvtSeekRelativeToCurrent | EvtSeekStrict) && GetLastError() == 15012);
            CHECK(pSeek(q3, INT64_MAX, NULL, 0, EvtSeekRelativeToLast));
            got = NULL; rgot = 0;
            SetLastError(0);
            CHECK(!pNext(q3, 1, &got, 0, 0, &rgot) && GetLastError() == ERROR_NO_MORE_ITEMS);
            CHECK(pSeek(q3, INT64_MIN, NULL, 0, EvtSeekRelativeToLast));
            got = NULL; rgot = 0;
            CHECK(pNext(q3, 1, &got, 0, 0, &rgot) && rgot == 1);
            if (got) {
                CHECK(pRender(rc1, got, EvtRenderEventValues, sizeof rbuf2, rbuf2, &u2, &pc2) &&
                      sv2[EvtSystemEventRecordId].UInt64Val == rec0);
                CHECK(pClose(got));
            }
            CHECK(pClose(bm_mid));
            CHECK(pClose(rc1));
            for (int i = 0; i < 3; i++) CHECK(pClose(e3[i]));
        }
        CHECK(pClose(q3));

        /* H4: EvtClearLog clears backing .evt and writes valid .evtx backup */
        WCHAR clr409[MAX_PATH] = { 0 };
        swprintf(clr409, MAX_PATH, L"%stitania_clr409_%lu.evtx", tmp_dir, GetCurrentProcessId());
        DeleteFileW(clr409);
        CHECK(pClearLog(NULL, L"TTClear409", clr409, 0));
        CHECK(pGetLogInfo(lh, EvtLogNumberOfLogRecords, sizeof vbuf, pv, &used) &&
              pv->Type == EvtVarTypeUInt64 && pv->UInt64Val == 0);
        CHECK(pClose(lh));

        EVT_HANDLE q_after = pQuery(NULL, L"TTClear409", L"*", EvtQueryChannelPath);
        CHECK(q_after != NULL);
        EVT_HANDLE dummy = NULL;
        DWORD rdum = 99;
        SetLastError(0);
        CHECK(!pNext(q_after, 1, &dummy, 0, 0, &rdum) && GetLastError() == ERROR_NO_MORE_ITEMS && rdum == 0);
        CHECK(pClose(q_after));

        EVT_HANDLE bh = pOpenLog(NULL, clr409, EvtOpenFilePath);
        CHECK(bh != NULL && pClose(bh));
        DeleteFileW(clr409);
    }

    /* 9. Safe guest memory probing on PAGE_NOACCESS */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard != NULL);
    if (guard) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp));
        guard[4095] = 'A';
        SetLastError(0);
        CHECK(!pOpenChCfg(NULL, (LPCWSTR)(guard + 4095), 0) && GetLastError() == ERROR_NOACCESS);
        EVT_HANDLE ce2 = pOpenChEnum(NULL, 0);
        CHECK(ce2 != NULL);
        SetLastError(0);
        CHECK(!pNextCh(ce2, 0, NULL, (PDWORD)(guard + 4096)) && GetLastError() == ERROR_NOACCESS);
        CHECK(pClose(ce2));
        VirtualFree(guard, 0, MEM_RELEASE);
    }
}

/* Topic 385: Concurrent read-only readers (O_RDONLY + LOCK_SH) and empty-log reclaim append (live == 0). */
struct ro_reader_arg { DWORD expected, oldest; };
static DWORD WINAPI ro_reader_thread(void *arg)
{
    const struct ro_reader_arg *a = (const struct ro_reader_arg *)arg;
    HANDLE h = OpenEventLogA(NULL, "TTSmall");
    if (!h) return 1;
    BYTE buf[4096];
    for (int i = 0; i < 40; i++) {
        DWORD n = 0, rd = 0, need = 0;
        if (!GetNumberOfEventLogRecords(h, &n) || n != a->expected) { CloseEventLog(h); return 2; }
        if (!ReadEventLogA(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, a->oldest, buf, sizeof buf, &rd, &need) || rd < sizeof(EVENTLOGRECORD)) {
            CloseEventLog(h);
            return 3;
        }
    }
    CloseEventLog(h);
    return 0;
}
static void test_concurrent_readers_and_empty_reclaim(void)
{
    make_log("TTSmall", 0x10000, 0, TRUE);
    HANDLE h = OpenEventLogA(NULL, "TTSmall");
    CHECK(h != NULL && ClearEventLogA(h, NULL));
    /* Populate 5 records and run 4 concurrent read-only reader threads under LOCK_SH. */
    for (int i = 0; i < 5; i++)
        CHECK(ReportEventA(h, EVENTLOG_INFORMATION_TYPE, 0, 9100 + i, NULL, 0, 0, NULL, NULL));
    struct ro_reader_arg arg = { 5, 0 };
    CHECK(GetOldestEventLogRecord(h, &arg.oldest) && arg.oldest > 0);
    HANDLE ts[4];
    for (int i = 0; i < 4; i++) ts[i] = CreateThread(NULL, 0, ro_reader_thread, &arg, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(ts[i] && WaitForSingleObject(ts[i], 15000) == WAIT_OBJECT_0);
        DWORD rc = 99;
        if (ts[i]) { GetExitCodeThread(ts[i], &rc); CloseHandle(ts[i]); }
        CHECK(rc == 0);
    }
    /* Exercise empty-log front reclaim (live == 0): MaxSize minimum is 64 KiB, so write two
     * 40 KiB records; the second evicts the first completely (n.StartOffset == n.EndOffset, live == 0). */
    make_log("TTTiny", 0x10000, 0, TRUE);
    HANDLE ht = OpenEventLogA(NULL, "TTTiny");
    CHECK(ht != NULL && ClearEventLogA(ht, NULL));
    static BYTE big[40000];
    static BYTE rbuf[44000];
    memset(big, 0x5a, sizeof big);
    CHECK(ReportEventA(ht, EVENTLOG_INFORMATION_TYPE, 0, 9201, NULL, 0, sizeof big, NULL, big));
    CHECK(ReportEventA(ht, EVENTLOG_INFORMATION_TYPE, 0, 9202, NULL, 0, sizeof big, NULL, big));
    DWORD n = 0, oldest = 0, rd = 0, need = 0;
    CHECK(GetNumberOfEventLogRecords(ht, &n) && n == 1);
    CHECK(GetOldestEventLogRecord(ht, &oldest));
    CHECK(ReadEventLogA(ht, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, oldest, rbuf, sizeof rbuf, &rd, &need) && rd >= sizeof(EVENTLOGRECORD));
    EVENTLOGRECORD *e = (EVENTLOGRECORD *)rbuf;
    CHECK(e->EventID == 9202 && e->DataLength == sizeof big);
    CloseEventLog(ht);
    CloseEventLog(h);
}

static int uac_save_check(void)
{
    typedef EVT_HANDLE (WINAPI *open_chcfg_t)(EVT_HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *save_chcfg_t)(EVT_HANDLE, DWORD);
    typedef BOOL (WINAPI *close_t)(EVT_HANDLE);
    HMODULE w = LoadLibraryA("wevtapi.dll");
    if (!w) return 1;
    open_chcfg_t pOpen = (open_chcfg_t)(void *)GetProcAddress(w, "EvtOpenChannelConfig");
    save_chcfg_t pSave = (save_chcfg_t)(void *)GetProcAddress(w, "EvtSaveChannelConfig");
    close_t pClose = (close_t)(void *)GetProcAddress(w, "EvtClose");
    if (!pOpen || !pSave || !pClose) return 2;
    EVT_HANDLE c = pOpen(NULL, L"Application", 0);
    if (!c) return 3;
    SetLastError(0);
    BOOL ok = pSave(c, 0);
    DWORD err = GetLastError();
    pClose(c);
    if (ok || err != ERROR_ACCESS_DENIED) {
        printf("FAIL uac-save: ok=%d err=%lu\n", (int)ok, err);
        return 4;
    }
    printf("UAC SAVE DENIED OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "child")) return child(strtoul(argv[2], NULL, 10));
    if (argc > 1 && !strcmp(argv[1], "uac-save")) return uac_save_check();
    test_errors();
    test_readwrite();
    test_concurrent();
    test_corrupt();
    test_limits();
    test_reader_race();
    test_concurrent_readers_and_empty_reclaim();
    test_evt_subscribe();
    test_wevtapi();
    if (fails) { printf("EVENTLOG FAILED (%d)\n", fails); return 1; }
    printf("EVENTLOG OK\n");
    return 0;
}
