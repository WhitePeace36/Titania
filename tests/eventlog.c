/* The classic event log (src/eventlog.cpp): RegisterEventSource/ReportEvent/DeregisterEventSource,
 * OpenEventLog/ReadEventLog/GetNumberOfEventLogRecords/GetOldestEventLogRecord/ClearEventLog/CloseEventLog.
 * Error orders follow Wine's advapi32 eventlog tests (which record Windows' answers).
 *   eventlog.exe              everything; starts "eventlog.exe child" to read and write from another process
 *   eventlog.exe child        reports one event to TTLog through TTSrc and checks the parent's records */
#include <stdio.h>
#include <string.h>
#include <windows.h>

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
    /* counts: the pointer, then the handle; outputs untouched */
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(NULL, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(NULL, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!ClearEventLogA(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ReadEventLog: flags and pointers before the handle; read/needed untouched */
    BYTE buf[sizeof(EVENTLOGRECORD)];
    DWORD rd = 0xdeadbeef, need = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, 0, 0, NULL, 0, &rd, &need) && GetLastError() == ERROR_INVALID_PARAMETER && rd == 0xdeadbeef && need == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, NULL, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogW(NULL, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, buf, sizeof buf, NULL, &need) && GetLastError() == ERROR_INVALID_PARAMETER);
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

/* wevtapi's EvtSubscribe: no channel to subscribe to; argument checks first (bug: missing, ARC Raiders imports it) */
static void test_evt_subscribe(void)
{
    typedef HANDLE (WINAPI *sub_t)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, HANDLE, void *, void *, DWORD);
    HMODULE w = LoadLibraryA("wevtapi.dll");
    sub_t sub = w ? (sub_t)GetProcAddress(w, "EvtSubscribe") : NULL;
    if (!sub) { printf("FAIL EvtSubscribe missing\n"); fails++; return; }
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!sub(NULL, ev, L"Application", L"*", NULL, NULL, NULL, 1 /* EvtSubscribeToFutureEvents */) && GetLastError() == 15007 /* ERROR_EVT_CHANNEL_NOT_FOUND */);
    SetLastError(0xdeadbeef);
    CHECK(!sub(NULL, ev, L"Application", NULL, NULL, NULL, NULL, 2 | 0x1000 | 0x10000) && GetLastError() == 15007);
    SetLastError(0xdeadbeef);   /* callback without signal event: valid args, no channel */
    CHECK(!sub(NULL, NULL, L"Application", L"*", NULL, NULL, (void *)test_evt_subscribe, 1) && GetLastError() == 15007);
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

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "child")) return child(strtoul(argv[2], NULL, 10));
    test_errors();
    test_readwrite();
    test_concurrent();
    test_corrupt();
    test_limits();
    test_reader_race();
    test_concurrent_readers_and_empty_reclaim();
    test_evt_subscribe();
    if (fails) { printf("EVENTLOG FAILED (%d)\n", fails); return 1; }
    printf("EVENTLOG OK\n");
    return 0;
}
