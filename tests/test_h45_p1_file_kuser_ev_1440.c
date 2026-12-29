/* Regression test for Hunt 44/45 P1/P2 fixes across:
 * - src/file.cpp (H44-SCW-04/07, H45-NFI-04):
 *   CreateFile2 ep snapshot, ReadFileEx/WriteFileEx tt_code_callable & ex_ends APC hold,
 *   ReadFileScatter/WriteFileGather OVERLAPPED + segment snapshot, NtReadFile/NtWriteFile key peek
 * - src/kuser.cpp (H44-SCW-08):
 *   files_reach atomic once-init + KeepErrno across absolute waits
 * - src/kernel32_sysinfo.cpp (H44-SCW-08):
 *   KeepErrno across GetSystemTimes, GetProcessTimes, GetThreadTimes, GetProcessIoCounters,
 *   GetLogicalProcessorInformationEx, GlobalMemoryStatusEx
 * - src/eventlog.cpp (H44-SCW-09):
 *   ReportEventA safe A16->u16string conversion & round-trip */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu errno=%d)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, GetLastError(), errno); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} CF2_EXT_PARAMS;

typedef HANDLE (WINAPI *pfn_CreateFile2)(LPCWSTR, DWORD, DWORD, DWORD, CF2_EXT_PARAMS *);

typedef struct {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef LONG (WINAPI *pfn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *pfn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, void *, ULONG, LARGE_INTEGER *, ULONG *);

static volatile LONG g_ex_calls = 0;
static volatile DWORD g_ex_err = 0xdeadbeef;
static volatile DWORD g_ex_bytes = 0xdeadbeef;
static LPOVERLAPPED g_ex_ov = NULL;

static VOID WINAPI valid_io_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    InterlockedIncrement(&g_ex_calls);
    g_ex_err = err;
    g_ex_bytes = bytes;
    g_ex_ov = ov;
}

static void test_file_fixes(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(dir, L"h45", 0, path) != 0, "GetTempFileNameW");

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateFile2 pCF2 = (pfn_CreateFile2)(void *)GetProcAddress(k32, "CreateFile2");
    CHECK(pCF2 != NULL, "CreateFile2 export present");

    /* CreateFile2 with unmapped ep -> ERROR_INVALID_PARAMETER, no crash */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(unmapped != NULL, "VirtualAlloc reserve");
    if (pCF2 && unmapped) {
        SetLastError(0);
        HANDLE hbad = pCF2(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           CREATE_ALWAYS, (CF2_EXT_PARAMS *)unmapped);
        CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateFile2 unmapped ep (h=%p)", hbad);

        /* Wrong dwSize */
        CF2_EXT_PARAMS bad_ep;
        memset(&bad_ep, 0, sizeof bad_ep);
        bad_ep.dwSize = sizeof(bad_ep) - 4;
        SetLastError(0);
        hbad = pCF2(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    CREATE_ALWAYS, &bad_ep);
        CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateFile2 bad dwSize");

        /* Valid ep */
        CF2_EXT_PARAMS good_ep;
        memset(&good_ep, 0, sizeof good_ep);
        good_ep.dwSize = sizeof(good_ep);
        good_ep.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
        HANDLE hf = pCF2(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         CREATE_ALWAYS, &good_ep);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile2 valid ep");
        if (hf != INVALID_HANDLE_VALUE) {
            /* WriteFileEx / ReadFileEx with non-executable data buffer as completion routine -> ERROR_INVALID_PARAMETER */
            static unsigned char nonexec_data[64] = { 0xC3 };
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            const char msg[] = "HelloH45ExIO!";
            char rbuf[64];
            memset(rbuf, 0, sizeof rbuf);

            /* Handle & buffer checks precede tt_code_callable (Win11 / ntdll_conf_583 parity) */
            SetLastError(0);
            BOOL ok = WriteFileEx(INVALID_HANDLE_VALUE, msg, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)1);
            CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE,
                  "WriteFileEx bad handle precedes bogus cb");

            SetLastError(0);
            ok = WriteFileEx(hf, NULL, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)1);
            CHECK(!ok && GetLastError() == ERROR_INVALID_USER_BUFFER,
                  "WriteFileEx NULL buf precedes bogus cb");

            SetLastError(0);
            ok = ReadFileEx(hf, NULL, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)1);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS,
                  "ReadFileEx NULL buf precedes bogus cb");

            SetLastError(0);
            ok = WriteFileEx(hf, msg, (DWORD)(sizeof(msg) - 1), &ov,
                             (LPOVERLAPPED_COMPLETION_ROUTINE)(void *)nonexec_data);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WriteFileEx non-exec data cb rejected");

            SetLastError(0);
            ok = ReadFileEx(hf, rbuf, (DWORD)(sizeof(msg) - 1), &ov,
                            (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)0x1234);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "ReadFileEx bogus cb rejected");

            /* Valid WriteFileEx + ReadFileEx + APC delivery via SleepEx(0, TRUE) */
            g_ex_calls = 0; g_ex_err = 0xdeadbeef; g_ex_bytes = 0xdeadbeef; g_ex_ov = NULL;
            memset(&ov, 0, sizeof ov);
            ok = WriteFileEx(hf, msg, (DWORD)(sizeof(msg) - 1), &ov, valid_io_cb);
            CHECK(ok, "WriteFileEx valid cb");
            CHECK(g_ex_calls == 0, "WriteFileEx did not fire cb synchronously");
            DWORD wr = SleepEx(0, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && g_ex_calls == 1 && g_ex_err == 0 &&
                  g_ex_bytes == (DWORD)(sizeof(msg) - 1) && g_ex_ov == &ov,
                  "WriteFileEx APC wr=%lu calls=%ld err=%lu bytes=%lu",
                  (unsigned long)wr, (long)g_ex_calls, (unsigned long)g_ex_err, (unsigned long)g_ex_bytes);

            g_ex_calls = 0; g_ex_err = 0xdeadbeef; g_ex_bytes = 0xdeadbeef; g_ex_ov = NULL;
            memset(&ov, 0, sizeof ov);
            ok = ReadFileEx(hf, rbuf, (DWORD)(sizeof(msg) - 1), &ov, valid_io_cb);
            CHECK(ok, "ReadFileEx valid cb");
            wr = SleepEx(0, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && g_ex_calls == 1 && g_ex_err == 0 &&
                  g_ex_bytes == (DWORD)(sizeof(msg) - 1) && g_ex_ov == &ov &&
                  memcmp(rbuf, msg, sizeof(msg) - 1) == 0,
                  "ReadFileEx APC round-trip wr=%lu calls=%ld err=%lu bytes=%lu",
                  (unsigned long)wr, (long)g_ex_calls, (unsigned long)g_ex_err, (unsigned long)g_ex_bytes);

            /* ReadFileEx past EOF delivers ERROR_HANDLE_EOF via APC */
            g_ex_calls = 0; g_ex_err = 0xdeadbeef; g_ex_bytes = 0xdeadbeef; g_ex_ov = NULL;
            memset(&ov, 0, sizeof ov);
            ov.Offset = 4096;
            ok = ReadFileEx(hf, rbuf, 16, &ov, valid_io_cb);
            CHECK(ok, "ReadFileEx EOF valid cb");
            wr = SleepEx(0, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && g_ex_calls == 1 && g_ex_err == ERROR_HANDLE_EOF && g_ex_bytes == 0,
                  "ReadFileEx EOF APC wr=%lu calls=%ld err=%lu bytes=%lu",
                  (unsigned long)wr, (long)g_ex_calls, (unsigned long)g_ex_err, (unsigned long)g_ex_bytes);

            /* NtWriteFile / NtReadFile with valid & unmapped key pointer */
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pfn_NtWriteFile pNtW = (pfn_NtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
            pfn_NtReadFile pNtR = (pfn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
            if (pNtW && pNtR) {
                IO_STATUS_BLOCK_T iosb;
                memset(&iosb, 0, sizeof iosb);
                LARGE_INTEGER off;
                off.QuadPart = 0;
                ULONG key = 0;
                LONG st = pNtW(hf, NULL, NULL, NULL, &iosb, msg, (ULONG)(sizeof(msg) - 1), &off, (ULONG *)unmapped);
                CHECK(st == (LONG)0xC0000005, "NtWriteFile unmapped key -> STATUS_ACCESS_VIOLATION (0x%08lx)", (unsigned long)st);
                st = pNtR(hf, NULL, NULL, NULL, &iosb, rbuf, (ULONG)(sizeof(msg) - 1), &off, (ULONG *)unmapped);
                CHECK(st == (LONG)0xC0000005, "NtReadFile unmapped key -> STATUS_ACCESS_VIOLATION (0x%08lx)", (unsigned long)st);
                st = pNtR(hf, NULL, NULL, NULL, &iosb, rbuf, (ULONG)(sizeof(msg) - 1), &off, &key);
                CHECK(st == 0 && iosb.Information == (ULONG_PTR)(sizeof(msg) - 1),
                      "NtReadFile valid key st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
            }
            CloseHandle(hf);
        }

        /* ReadFileScatter / WriteFileGather snapshot & fault safety */
        HANDLE hsg = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                 FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hsg != INVALID_HANDLE_VALUE, "CreateFileW NO_BUFFERING|OVERLAPPED");
        if (hsg != INVALID_HANDLE_VALUE) {
            BYTE *p1 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *p2 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(p1 && p2, "VirtualAlloc scatter/gather pages");
            if (p1 && p2) {
                memset(p1, 0xA5, 4096);
                memset(p2, 0x5A, 4096);
                FILE_SEGMENT_ELEMENT seg[3];
                memset(seg, 0, sizeof seg);
                seg[0].Buffer = p1;
                seg[1].Buffer = p2;
                OVERLAPPED ov;
                memset(&ov, 0, sizeof ov);
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                BOOL ok = WriteFileGather(hsg, seg, 8192, NULL, &ov);
                CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "WriteFileGather pending");
                DWORD xfer = 0;
                CHECK(GetOverlappedResult(hsg, &ov, &xfer, TRUE) && xfer == 8192,
                      "WriteFileGather completed xfer=%lu", (unsigned long)xfer);

                /* Unmapped seg / unmapped ov rejected cleanly without crash */
                SetLastError(0);
                ok = ReadFileScatter(hsg, (FILE_SEGMENT_ELEMENT *)unmapped, 4096, NULL, &ov);
                CHECK(!ok && GetLastError() == ERROR_NOACCESS, "ReadFileScatter unmapped seg");
                SetLastError(0);
                ok = ReadFileScatter(hsg, seg, 4096, NULL, (LPOVERLAPPED)unmapped);
                CHECK(!ok && GetLastError() == ERROR_NOACCESS, "ReadFileScatter unmapped ov");

                /* Valid ReadFileScatter round-trip */
                memset(p1, 0, 4096);
                memset(p2, 0, 4096);
                ResetEvent(ov.hEvent);
                ok = ReadFileScatter(hsg, seg, 8192, NULL, &ov);
                CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ReadFileScatter pending");
                xfer = 0;
                CHECK(GetOverlappedResult(hsg, &ov, &xfer, TRUE) && xfer == 8192 &&
                      p1[0] == 0xA5 && p1[4095] == 0xA5 && p2[0] == 0x5A && p2[4095] == 0x5A,
                      "ReadFileScatter round-trip xfer=%lu", (unsigned long)xfer);
                CloseHandle(ov.hEvent);
            }
            if (p1) VirtualFree(p1, 0, MEM_RELEASE);
            if (p2) VirtualFree(p2, 0, MEM_RELEASE);
            CloseHandle(hsg);
        }
    }
    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    DeleteFileW(path);
}

static void test_errno_preservation(void)
{
    FILETIME ft1, ft2, ft3, ft4;
    errno = 41;
    CHECK(GetSystemTimes(&ft1, &ft2, &ft3), "GetSystemTimes");
    CHECK(errno == 41, "GetSystemTimes preserved errno (got %d)", errno);

    errno = 42;
    CHECK(GetProcessTimes(GetCurrentProcess(), &ft1, &ft2, &ft3, &ft4), "GetProcessTimes(self)");
    CHECK(errno == 42, "GetProcessTimes(self) preserved errno (got %d)", errno);

    errno = 43;
    CHECK(GetThreadTimes(GetCurrentThread(), &ft1, &ft2, &ft3, &ft4), "GetThreadTimes(self)");
    CHECK(errno == 43, "GetThreadTimes(self) preserved errno (got %d)", errno);

    IO_COUNTERS ioc;
    memset(&ioc, 0, sizeof ioc);
    errno = 44;
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &ioc), "GetProcessIoCounters(self)");
    CHECK(errno == 44, "GetProcessIoCounters(self) preserved errno (got %d)", errno);

    MEMORYSTATUSEX ms;
    memset(&ms, 0, sizeof ms);
    ms.dwLength = sizeof ms;
    errno = 45;
    CHECK(GlobalMemoryStatusEx(&ms), "GlobalMemoryStatusEx");
    CHECK(errno == 45, "GlobalMemoryStatusEx preserved errno (got %d)", errno);

    DWORD lpi_len = 0;
    errno = 46;
    BOOL lpi_ok = GetLogicalProcessorInformationEx(RelationAll, NULL, &lpi_len);
    CHECK(!lpi_ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && lpi_len > 0,
          "GetLogicalProcessorInformationEx size query");
    CHECK(errno == 46, "GetLogicalProcessorInformationEx preserved errno (got %d)", errno);

    /* Exercise kuser files_reach / tt_kuser_reach via short absolute waitable timer */
    HANDLE timer = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(timer != NULL, "CreateWaitableTimerW");
    if (timer) {
        FILETIME now_ft;
        GetSystemTimeAsFileTime(&now_ft);
        ULARGE_INTEGER due;
        due.LowPart = now_ft.dwLowDateTime;
        due.HighPart = now_ft.dwHighDateTime;
        due.QuadPart += 20000ULL; /* +2 ms absolute FILETIME */
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)due.QuadPart;
        errno = 47;
        CHECK(SetWaitableTimer(timer, &li, 0, NULL, NULL, FALSE), "SetWaitableTimer(abs)");
        CHECK(WaitForSingleObject(timer, 5000) == WAIT_OBJECT_0, "WaitForSingleObject(abs timer)");
        CHECK(errno == 47, "absolute timer wait (kuser files_reach/reach) preserved errno (got %d)", errno);
        CloseHandle(timer);
    }
}

static void test_report_event_a(void)
{
    static const char *KEY = "SYSTEM\\CurrentControlSet\\Services\\EventLog\\TTLogH45";
    HKEY k = NULL, s = NULL;
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, KEY, &k) == 0, "RegCreateKeyA TTLogH45");
    if (k) {
        CHECK(RegCreateKeyA(k, "TTSrcH45", &s) == 0, "RegCreateKeyA TTSrcH45");
        if (s) RegCloseKey(s);
        RegCloseKey(k);
    }

    HANDLE hlog = OpenEventLogA(NULL, "TTLogH45");
    CHECK(hlog != NULL, "OpenEventLogA TTLogH45");
    if (hlog) {
        CHECK(ClearEventLogA(hlog, NULL), "ClearEventLogA TTLogH45");
        HANDLE hsrc = RegisterEventSourceA(NULL, "TTSrcH45");
        CHECK(hsrc != NULL, "RegisterEventSourceA TTSrcH45");
        if (hsrc) {
            const char *strs[3] = { "AlphaEvent", "", "GammaPayload" };
            const BYTE raw[4] = { 0x11, 0x22, 0x33, 0x44 };
            CHECK(ReportEventA(hsrc, EVENTLOG_INFORMATION_TYPE, 7, 0x1234, NULL, 3, sizeof raw, strs, (void *)raw),
                  "ReportEventA round-trip write");

            /* Bad string pointer in strs array -> ERROR_INVALID_PARAMETER, no crash */
            void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
            if (unmapped) {
                const char *bad_strs[2] = { "Good", (const char *)unmapped };
                SetLastError(0);
                CHECK(!ReportEventA(hsrc, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 2, 0, bad_strs, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER,
                      "ReportEventA unmapped string pointer rejected");
                VirtualFree(unmapped, 0, MEM_RELEASE);
            }
            DeregisterEventSource(hsrc);
        }

        BYTE buf[4096];
        DWORD rd = 0, need = 0;
        CHECK(ReadEventLogA(hlog, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, buf, sizeof buf, &rd, &need) &&
              rd >= sizeof(EVENTLOGRECORD),
              "ReadEventLogA read back");
        if (rd >= sizeof(EVENTLOGRECORD)) {
            const EVENTLOGRECORD *rec = (const EVENTLOGRECORD *)buf;
            CHECK(rec->EventID == 0x1234 && rec->EventCategory == 7 && rec->NumStrings == 3 && rec->DataLength == 4,
                  "EVENTLOGRECORD header id=0x%lx cat=%u nstr=%u dlen=%lu",
                  (unsigned long)rec->EventID, (unsigned)rec->EventCategory,
                  (unsigned)rec->NumStrings, (unsigned long)rec->DataLength);
            const char *p = (const char *)(buf + rec->StringOffset);
            CHECK(strcmp(p, "AlphaEvent") == 0, "str[0]='%s'", p);
            p += strlen(p) + 1;
            CHECK(strcmp(p, "") == 0, "str[1]='%s'", p);
            p += strlen(p) + 1;
            CHECK(strcmp(p, "GammaPayload") == 0, "str[2]='%s'", p);
            const BYTE *dp = buf + rec->DataOffset;
            CHECK(dp[0] == 0x11 && dp[1] == 0x22 && dp[2] == 0x33 && dp[3] == 0x44, "binary payload match");
        }
        ClearEventLogA(hlog, NULL);
        CloseEventLog(hlog);
    }

    RegDeleteKeyA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\TTLogH45\\TTSrcH45");
    RegDeleteKeyA(HKEY_LOCAL_MACHINE, KEY);
}

int main(void)
{
    test_file_fixes();
    test_errno_preservation();
    test_report_event_a();
    if (g_fail) {
        fprintf(stderr, "TEST_H45_P1_FILE_KUSER_EV_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H45_P1_FILE_KUSER_EV_1440 OK\n");
    return 0;
}
