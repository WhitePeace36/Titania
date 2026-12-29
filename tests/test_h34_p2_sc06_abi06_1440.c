/*
 * Bug Hunt 34 P2 regression test (H34-SC-06, H34-ABI-06, H34-UNIFY-08, H34-ABI-05, H34-ABI-02 sibling):
 *   1. proclist.cpp (H34-ABI-05): CRT errno preserved across successful OpenProcess,
 *      GetExitCodeProcess (live & exited), QueryFullProcessImageNameW, ProcessIdToSessionId,
 *      GetProcessTimes, NtQueryInformationProcess, CreateToolhelp32Snapshot, and OpenThread.
 *   2. share.cpp (H34-ABI-02 sibling): CreateFileW + SetEndOfFile (init_lock_dir, open_lock_file,
 *      tt_share_cut / tt_ftruncate_eintr) works cleanly and preserves CRT errno; run_tests.sh also
 *      verifies .hint symlink/0666/FIFO defense, redist.cpp symlink/FIFO rejection, and redist_ui.cpp.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [h34_p2_sc06_abi06:%d]: " fmt " (gle=%lu errno=%d)\n", \
               __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError(), errno); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    ULONG_PTR Reserved1;
    void     *PebBaseAddress;
    ULONG_PTR Reserved2[2];
    ULONG_PTR UniqueProcessId;
    ULONG_PTR Reserved3;
} PBI_;

typedef LONG (WINAPI *fn_NtQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);

static void test_share_smoke(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n || n >= MAX_PATH) return;

    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%sh34_share_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());

    errno = EACCES;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW");
    CHECK(errno == EACCES, "CreateFileW preserved errno=%d", errno);
    if (h == INVALID_HANDLE_VALUE) return;

    DWORD wr = 0;
    CHECK(WriteFile(h, "0123456789", 10, &wr, NULL) && wr == 10, "WriteFile wr=%lu", (unsigned long)wr);

    errno = EACCES;
    CHECK(SetFilePointer(h, 4, NULL, FILE_BEGIN) == 4, "SetFilePointer");
    CHECK(SetEndOfFile(h), "SetEndOfFile (tt_share_cut / tt_ftruncate_eintr)");
    CHECK(errno == EACCES, "SetEndOfFile preserved errno=%d", errno);
    CHECK(GetFileSize(h, NULL) == 4, "GetFileSize after truncate");

    CloseHandle(h);
    DeleteFileW(path);
}

static void test_proclist_errno(void)
{
    DWORD self_pid = GetCurrentProcessId();
    char ev_ready_name[96], ev_done_name[96];
    snprintf(ev_ready_name, sizeof ev_ready_name, "Local\\H34Ready_%lu_%lu",
             (unsigned long)self_pid, (unsigned long)GetTickCount());
    snprintf(ev_done_name, sizeof ev_done_name, "Local\\H34Done_%lu_%lu",
             (unsigned long)self_pid, (unsigned long)GetTickCount());

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done  = CreateEventA(NULL, TRUE, FALSE, ev_done_name);
    CHECK(ev_ready != NULL && ev_done != NULL, "CreateEventA");
    if (!ev_ready || !ev_done) {
        if (ev_ready) CloseHandle(ev_ready);
        if (ev_done) CloseHandle(ev_done);
        return;
    }

    char exe[MAX_PATH] = { 0 };
    DWORD elen = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(elen > 0 && elen < sizeof exe, "GetModuleFileNameA");

    char cmd[MAX_PATH + 256];
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %s", exe, ev_ready_name, ev_done_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;

    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA child");
    if (!ok) {
        CloseHandle(ev_ready);
        CloseHandle(ev_done);
        return;
    }

    CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "child ready");

    /* Verify live_member / with_page / tt_process_scope / tt_thread_scope / each_member preserve errno */
    errno = EACCES;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pi.dwProcessId);
    CHECK(hp != NULL, "OpenProcess child pid=%lu", (unsigned long)pi.dwProcessId);
    CHECK(errno == EACCES, "OpenProcess clobbered errno=%d", errno);

    DWORD code = 0;
    errno = EACCES;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE,
          "GetExitCodeProcess live code=%lu", (unsigned long)code);
    CHECK(errno == EACCES, "GetExitCodeProcess(live) clobbered errno=%d", errno);

    if (hp) {
        WCHAR img[MAX_PATH] = { 0 };
        DWORD ilen = MAX_PATH;
        errno = EACCES;
        CHECK(QueryFullProcessImageNameW(hp, 0, img, &ilen) && ilen > 0,
              "QueryFullProcessImageNameW");
        CHECK(errno == EACCES, "QueryFullProcessImageNameW clobbered errno=%d", errno);

        FILETIME ct, et, kt, ut;
        errno = EACCES;
        CHECK(GetProcessTimes(hp, &ct, &et, &kt, &ut), "GetProcessTimes");
        CHECK(errno == EACCES, "GetProcessTimes clobbered errno=%d", errno);

        fn_NtQIP pNtQIP = (fn_NtQIP)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
        CHECK(pNtQIP != NULL, "resolve NtQueryInformationProcess");
        if (pNtQIP) {
            ULONG sess_info = 0xFFFFFFFFu, retlen = 0;
            errno = EACCES;
            LONG st = pNtQIP(hp, 24 /* ProcessSessionInformation */, &sess_info, (ULONG)sizeof sess_info, &retlen);
            CHECK(st == 0, "NtQueryInformationProcess(ProcessSessionInformation) st=%#lx", (unsigned long)st);
            CHECK(errno == EACCES, "NtQueryInformationProcess(Session) clobbered errno=%d", errno);

            PBI_ pbi;
            memset(&pbi, 0, sizeof pbi);
            errno = EACCES;
            st = pNtQIP(GetCurrentProcess(), 0 /* ProcessBasicInformation */, &pbi, (ULONG)sizeof pbi, &retlen);
            CHECK(st == 0 && (DWORD)pbi.UniqueProcessId == self_pid,
                  "NtQueryInformationProcess(self PBI) st=%#lx", (unsigned long)st);
            CHECK(errno == EACCES, "NtQueryInformationProcess(self PBI) clobbered errno=%d", errno);
        }
        CloseHandle(hp);
    }

    DWORD sess = 0xFFFFFFFFu;
    errno = EACCES;
    CHECK(ProcessIdToSessionId(pi.dwProcessId, &sess), "ProcessIdToSessionId");
    CHECK(errno == EACCES, "ProcessIdToSessionId clobbered errno=%d", errno);

    errno = EACCES;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    CHECK(errno == EACCES, "CreateToolhelp32Snapshot clobbered errno=%d", errno);
    if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);

    /* OpenThread on a bogus TID exercises proclist tt_thread_scope without hbroker RPC */
    errno = EACCES;
    HANDLE ht_bad = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFF0u);
    CHECK(ht_bad == NULL, "OpenThread(bogus tid) should fail");
    CHECK(errno == EACCES, "OpenThread(tt_thread_scope) clobbered errno=%d", errno);

    /* OpenThread on self TID */
    errno = EACCES;
    HANDLE ht_self = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(ht_self != NULL, "OpenThread(self)");
    CHECK(errno == EACCES, "OpenThread(self) clobbered errno=%d", errno);
    if (ht_self) CloseHandle(ht_self);

    /* Also check errno = ENOMEM is preserved (not zeroed!) on cached/uncached process queries */
    errno = ENOMEM;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE, "GetExitCodeProcess(ENOMEM)");
    CHECK(errno == ENOMEM, "GetExitCodeProcess(ENOMEM) clobbered errno=%d", errno);

    SetEvent(ev_done);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait child exit");

    code = 0;
    errno = EACCES;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 42,
          "GetExitCodeProcess(exited) code=%lu", (unsigned long)code);
    CHECK(errno == EACCES, "GetExitCodeProcess(exited) clobbered errno=%d", errno);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "child") == 0) {
        HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE ev_done  = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }
        if (ev_done) { WaitForSingleObject(ev_done, 10000); CloseHandle(ev_done); }
        return 42;
    }
    if (argc >= 2 && strcmp(argv[1], "share_smoke") == 0) {
        test_share_smoke();
        if (g_fails == 0) {
            printf("SHARE_SMOKE OK\n");
            return 0;
        }
        return 1;
    }

    test_share_smoke();
    test_proclist_errno();

    if (g_fails == 0) {
        printf("TEST_H34_P2_SC06_ABI06_1440 OK\n");
        return 0;
    }
    printf("FAILED (%d)\n", g_fails);
    return 1;
}
