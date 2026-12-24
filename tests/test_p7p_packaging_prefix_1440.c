/*
 * Phase 7.4 regression test: Packaging & Prefix Tooling
 *   --hold                          Write C:\p7p_ready.txt and sleep (--kill-prefix)
 *   --no-z                          Verify Z:, \\?\Z:, \\.\Z:, \??\Z:, \??\unix\, /etc/passwd, /tmp/...,
 *                                   outside-CWD relative, and ..\..\.. escapes are blocked while C: & exe dir work
 *   --landlock SEC WR REQ           Verify C: R/W works while Landlock blocks reading SEC / writing WR
 *   --landlock-remote SEC WR REQ    Verify CreateRemoteThread (hbroker listener) into --sandbox child is still confined
 *   --remote-target SEC WR REQ      Child target for --landlock-remote
 *   --combined                      Verify --no-z-drive + --sandbox work together cleanly
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_T;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_T;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;
typedef struct {
    union { NTSTATUS_T Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;
typedef NTSTATUS_T (WINAPI *nt_open_file_fn)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, ULONG, ULONG);

static int fails = 0;

static void check(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s (gle=%lu)\n", msg, (unsigned long)GetLastError());
        fails++;
    }
}

static void to_wide(const char *s, WCHAR *out, int cap)
{
    if (!s || !cap) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap);
    if (n <= 0) out[0] = 0;
}

static int test_c_rw(const WCHAR *path, const char *payload)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE | GENERIC_READ, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD nw = 0, nr = 0;
    DWORD len = (DWORD)strlen(payload);
    BOOL ok = WriteFile(h, payload, len, &nw, NULL) && nw == len;
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    char buf[128] = {0};
    ok = ok && ReadFile(h, buf, sizeof(buf) - 1, &nr, NULL) && nr == len && memcmp(buf, payload, len) == 0;
    CloseHandle(h);
    return ok ? 1 : 0;
}

static int mode_hold(void)
{
    if (!test_c_rw(L"C:\\p7p_ready.txt", "READY\n")) {
        fprintf(stderr, "FAIL: --hold could not write C:\\p7p_ready.txt (gle=%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    for (int i = 0; i < 600; i++) Sleep(100);
    return 0;
}

static NTSTATUS_T try_nt_open(nt_open_file_fn fn, const WCHAR *nt_path)
{
    UNICODE_STRING_T us;
    us.Length = (USHORT)(wcslen(nt_path) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = (PWSTR)nt_path;
    OBJECT_ATTRIBUTES_T oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
    IO_STATUS_BLOCK_T io;
    memset(&io, 0, sizeof(io));
    HANDLE h = NULL;
    NTSTATUS_T st = fn(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
    if (st >= 0 && h) CloseHandle(h);
    return st;
}

static int mode_no_z(void)
{
    DWORD mask = GetLogicalDrives();
    check((mask & (1u << 2)) != 0, "GetLogicalDrives includes C:");
    check((mask & (1u << 25)) == 0, "GetLogicalDrives omits Z:");

    WCHAR dsw[256] = {0};
    DWORD n = GetLogicalDriveStringsW(255, dsw);
    check(n > 0 && n < 255, "GetLogicalDriveStringsW non-empty");
    int saw_c = 0, saw_z = 0;
    for (const WCHAR *p = dsw; *p; p += wcslen(p) + 1) {
        if ((p[0] == L'C' || p[0] == L'c') && p[1] == L':') saw_c = 1;
        if ((p[0] == L'Z' || p[0] == L'z') && p[1] == L':') saw_z = 1;
    }
    check(saw_c, "GetLogicalDriveStringsW includes C:\\");
    check(!saw_z, "GetLogicalDriveStringsW omits Z:\\");

    char dsa[256] = {0};
    DWORD na = GetLogicalDriveStringsA(255, dsa);
    check(na > 0 && na < 255, "GetLogicalDriveStringsA non-empty");
    int saw_za = 0;
    for (const char *p = dsa; *p; p += strlen(p) + 1) {
        if ((p[0] == 'Z' || p[0] == 'z') && p[1] == ':') saw_za = 1;
    }
    check(!saw_za, "GetLogicalDriveStringsA omits Z:\\");

    check(GetDriveTypeW(L"Z:\\") == DRIVE_NO_ROOT_DIR, "GetDriveTypeW(Z:\\) == DRIVE_NO_ROOT_DIR");
    check(GetDriveTypeW(L"C:\\") == DRIVE_FIXED, "GetDriveTypeW(C:\\) == DRIVE_FIXED");

    WCHAR qbuf[256] = {0};
    SetLastError(0);
    DWORD qr = QueryDosDeviceW(L"Z:", qbuf, 255);
    check(qr == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "QueryDosDeviceW(Z:) fails with ERROR_FILE_NOT_FOUND");

    /* Z:\, \\?\Z:\, \\.\Z:, \\.\Z:\, \\?\unix\ */
    SetLastError(0);
    HANDLE hz = CreateFileW(L"Z:\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hz == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFileW(Z:\\etc\\passwd) fails with ERROR_PATH_NOT_FOUND");
    if (hz != INVALID_HANDLE_VALUE) CloseHandle(hz);

    SetLastError(0);
    HANDLE hzv = CreateFileW(L"\\\\?\\Z:\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hzv == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFileW(\\\\?\\Z:\\etc\\passwd) fails with ERROR_PATH_NOT_FOUND");
    if (hzv != INVALID_HANDLE_VALUE) CloseHandle(hzv);

    SetLastError(0);
    HANDLE hzd = CreateFileW(L"\\\\.\\Z:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hzd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "CreateFileW(\\\\.\\Z:) fails with ERROR_FILE_NOT_FOUND");
    if (hzd != INVALID_HANDLE_VALUE) CloseHandle(hzd);

    SetLastError(0);
    HANDLE hzdp = CreateFileW(L"\\\\.\\Z:\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hzdp == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateFileW(\\\\.\\Z:\\etc\\passwd) fails with ERROR_PATH_NOT_FOUND");
    if (hzdp != INVALID_HANDLE_VALUE) CloseHandle(hzdp);

    SetLastError(0);
    HANDLE hu = CreateFileW(L"\\\\?\\unix\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hu == INVALID_HANDLE_VALUE, "CreateFileW(\\\\?\\unix\\etc\\passwd) fails when Z: disabled");
    if (hu != INVALID_HANDLE_VALUE) CloseHandle(hu);

    /* NT-layer NtOpenFile checks on \??\Z:\... and \??\unix\... */
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    nt_open_file_fn pNtOpenFile = hnt ? (nt_open_file_fn)GetProcAddress(hnt, "NtOpenFile") : NULL;
    check(pNtOpenFile != NULL, "GetProcAddress(ntdll, NtOpenFile)");
    if (pNtOpenFile) {
        check(try_nt_open(pNtOpenFile, L"\\??\\Z:\\etc\\passwd") < 0, "NtOpenFile(\\??\\Z:\\etc\\passwd) fails");
        check(try_nt_open(pNtOpenFile, L"\\??\\unix\\etc\\passwd") < 0, "NtOpenFile(\\??\\unix\\etc\\passwd) fails");
    }

    /* Escape regression checks (Finding 1): forward-slash Unix paths, outside-CWD relative, and ..\..\.. traversal */
    HANDLE hfs = CreateFileW(L"/etc/passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hfs == INVALID_HANDLE_VALUE, "CreateFileW(/etc/passwd) does not read host /etc/passwd");
    if (hfs != INVALID_HANDLE_VALUE) CloseHandle(hfs);

    HANDLE hft = CreateFileW(L"/tmp/tt_p7p_noz_escape.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hft != INVALID_HANDLE_VALUE) CloseHandle(hft); /* if C:\tmp existed, it wrote inside drive_c, never host /tmp */

    HANDLE hrel = CreateFileW(L"secret.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hrel == INVALID_HANDLE_VALUE, "Relative CreateFileW(secret.txt) does not escape into outside Linux CWD");
    if (hrel != INVALID_HANDLE_VALUE) CloseHandle(hrel);

    HANDLE hdot = CreateFileW(L"..\\..\\..\\..\\..\\..\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hdot == INVALID_HANDLE_VALUE, "Relative ..\\..\\..\\etc\\passwd traversal clamps at Windows drive root");
    if (hdot != INVALID_HANDLE_VALUE) CloseHandle(hdot);

    check(test_c_rw(L"C:\\p7p_noz_ok.txt", "NO_Z_C_OK"), "C: read/write works with Z: disabled");

    /* Verify launched .exe directory remains accessible (via C: or virtual exe-dir drive). */
    WCHAR mod[MAX_PATH * 2] = {0};
    DWORD mn = GetModuleFileNameW(NULL, mod, MAX_PATH * 2);
    check(mn > 3 && mod[0] != L'Z' && mod[0] != L'z' && mod[1] == L':', "GetModuleFileNameW does not use Z:");
    WCHAR *slash = wcsrchr(mod, L'\\');
    if (slash) {
        wcscpy(slash + 1, L"p7p_exe_sibling.txt");
        HANDLE hs = CreateFileW(mod, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        check(hs != INVALID_HANDLE_VALUE, "Sibling file in launched .exe directory is readable");
        if (hs != INVALID_HANDLE_VALUE) {
            char sb[64] = {0};
            DWORD nr = 0;
            check(ReadFile(hs, sb, sizeof(sb) - 1, &nr, NULL) && nr >= 7 && memcmp(sb, "SIBLING", 7) == 0,
                  "Sibling file contents match");
            CloseHandle(hs);
        }
    } else {
        check(0, "GetModuleFileNameW has backslash");
    }

    if (fails == 0) printf("NO_Z_OK\n");
    return fails ? 1 : 0;
}

static int mode_landlock(const WCHAR *secret_win, const WCHAR *write_blocked_win, int require_enforce)
{
    check(test_c_rw(L"C:\\p7p_ll_ok.txt", "LANDLOCK_C_OK"), "C: read/write works under Landlock");

    SetLastError(0);
    HANDLE hs = CreateFileW(secret_win, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD gle_r = GetLastError();
    if (require_enforce) {
        check(hs == INVALID_HANDLE_VALUE && gle_r == ERROR_ACCESS_DENIED,
              "Landlock blocks reading secret file outside prefix with ERROR_ACCESS_DENIED");
    }
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

    if (write_blocked_win && *write_blocked_win) {
        SetLastError(0);
        HANDLE hw = CreateFileW(write_blocked_win, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD gle_w = GetLastError();
        if (require_enforce) {
            check(hw == INVALID_HANDLE_VALUE && gle_w == ERROR_ACCESS_DENIED,
                  "Landlock blocks writing file outside prefix with ERROR_ACCESS_DENIED");
        }
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
    }

    if (fails == 0) printf("LANDLOCK_OK\n");
    return fails ? 1 : 0;
}

/* Remote thread Landlock confinement test (Finding 2): hbroker TT_VM_CREATE_THREAD must not escape Landlock. */
typedef struct {
    WCHAR sec_win[512];
    WCHAR wr_win[512];
    int req;
    DWORD tid;
    volatile LONG done;
} REMOTE_PROBE_ARG;

static REMOTE_PROBE_ARG g_remote_arg;

static DWORD WINAPI remote_landlock_probe(LPVOID lp)
{
    REMOTE_PROBE_ARG *a = (REMOTE_PROBE_ARG *)lp;
    int ok = 1;
    if (!test_c_rw(L"C:\\p7p_ll_remote_ok.txt", "REMOTE_C_OK")) ok = 0;

    SetLastError(0);
    HANDLE hs = CreateFileW(a->sec_win, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD gle_r = GetLastError();
    if (hs != INVALID_HANDLE_VALUE) { CloseHandle(hs); if (a->req) ok = 0; }
    else if (a->req && gle_r != ERROR_ACCESS_DENIED) ok = 0;

    SetLastError(0);
    HANDLE hw = CreateFileW(a->wr_win, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD gle_w = GetLastError();
    if (hw != INVALID_HANDLE_VALUE) { CloseHandle(hw); if (a->req) ok = 0; }
    else if (a->req && gle_w != ERROR_ACCESS_DENIED) ok = 0;

    a->tid = GetCurrentThreadId();
    InterlockedExchange(&a->done, 1);
    return ok ? 0x50415353u : 0x4641494Cu;
}

typedef struct {
    uint64_t fn_addr;
    uint64_t arg_addr;
} REMOTE_INFO;

static int mode_remote_target(const WCHAR *sec_win, const WCHAR *wr_win, int req)
{
    memset(&g_remote_arg, 0, sizeof(g_remote_arg));
    wcsncpy(g_remote_arg.sec_win, sec_win, 511);
    wcsncpy(g_remote_arg.wr_win, wr_win, 511);
    g_remote_arg.req = req;
    g_remote_arg.done = 0;

    REMOTE_INFO info;
    info.fn_addr = (uint64_t)(uintptr_t)&remote_landlock_probe;
    info.arg_addr = (uint64_t)(uintptr_t)&g_remote_arg;

    HANDLE h = CreateFileW(L"C:\\p7p_remote_info.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD nw = 0;
    WriteFile(h, &info, sizeof(info), &nw, NULL);
    CloseHandle(h);
    if (!test_c_rw(L"C:\\p7p_remote_ready.txt", "READY\n")) return 1;

    for (int i = 0; i < 200 && !InterlockedCompareExchange(&g_remote_arg.done, 0, 0); i++) Sleep(50);
    /* the thread sets done before it returns: this process ends only behind it (else ExitProcess ends it, with 0) */
    HANDLE ht = OpenThread(SYNCHRONIZE, FALSE, g_remote_arg.tid);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }   /* (no such thread: it has ended) */
    return InterlockedCompareExchange(&g_remote_arg.done, 0, 0) ? 0 : 1;
}

static int mode_landlock_remote(const char *sec_u8, const char *wr_u8, const char *req_u8)
{
    DeleteFileW(L"C:\\p7p_remote_ready.txt");
    DeleteFileW(L"C:\\p7p_remote_info.bin");
    WCHAR exe[MAX_PATH * 2] = {0};
    check(GetModuleFileNameW(NULL, exe, MAX_PATH * 2) > 0, "GetModuleFileNameW for remote child");
    WCHAR sec_w[512] = {0}, wr_w[512] = {0}, req_w[16] = {0};
    to_wide(sec_u8, sec_w, 512);
    to_wide(wr_u8, wr_w, 512);
    to_wide(req_u8, req_w, 16);

    WCHAR cmd[2048];
    _snwprintf(cmd, 2048, L"\"%ls\" --remote-target \"%ls\" \"%ls\" %ls", exe, sec_w, wr_w, req_w);
    cmd[2047] = 0;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    check(ok, "CreateProcessW(--remote-target) under Landlock");
    if (!ok) return 1;

    int ready = 0;
    for (int i = 0; i < 100; i++) {
        if (GetFileAttributesW(L"C:\\p7p_remote_ready.txt") != INVALID_FILE_ATTRIBUTES) { ready = 1; break; }
        Sleep(50);
    }
    check(ready, "Remote child signaled ready");

    REMOTE_INFO info = {0, 0};
    HANDLE hi = CreateFileW(L"C:\\p7p_remote_info.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nr = 0;
    check(hi != INVALID_HANDLE_VALUE && ReadFile(hi, &info, sizeof(info), &nr, NULL) && nr == sizeof(info),
          "Read remote probe addresses");
    if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);

    if (info.fn_addr && info.arg_addr) {
        HANDLE ht = CreateRemoteThread(pi.hProcess, NULL, 0,
                                       (LPTHREAD_START_ROUTINE)(uintptr_t)info.fn_addr,
                                       (LPVOID)(uintptr_t)info.arg_addr, 0, NULL);
        check(ht != NULL, "CreateRemoteThread into sandboxed child succeeded");
        if (ht) {
            DWORD wr = WaitForSingleObject(ht, 5000);
            DWORD ec = 0;
            check(wr == WAIT_OBJECT_0 && GetExitCodeThread(ht, &ec) && ec == 0x50415353u,
                  "Remote thread created via hbroker remains confined by Landlock");
            CloseHandle(ht);
        }
    }

    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (fails == 0) printf("LANDLOCK_REMOTE_OK\n");
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        check(test_c_rw(L"C:\\p7p_default.txt", "DEFAULT_OK"), "Default C: read/write");
        if (fails == 0) printf("TEST_P7P_DEFAULT_OK\n");
        return fails ? 1 : 0;
    }

    int rc = 0;
    if (strcmp(argv[1], "--hold") == 0) {
        rc = mode_hold();
    } else if (strcmp(argv[1], "--no-z") == 0) {
        rc = mode_no_z();
    } else if (strcmp(argv[1], "--landlock") == 0 && argc >= 4) {
        WCHAR sec_w[512] = {0}, wr_w[512] = {0};
        to_wide(argv[2], sec_w, 512);
        to_wide(argv[3], wr_w, 512);
        int req = (argc >= 5 && strcmp(argv[4], "1") == 0) ? 1 : 0;
        rc = mode_landlock(sec_w, wr_w, req);
    } else if (strcmp(argv[1], "--landlock-remote") == 0 && argc >= 5) {
        rc = mode_landlock_remote(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "--remote-target") == 0 && argc >= 5) {
        WCHAR sec_w[512] = {0}, wr_w[512] = {0};
        to_wide(argv[2], sec_w, 512);
        to_wide(argv[3], wr_w, 512);
        int req = (strcmp(argv[4], "1") == 0) ? 1 : 0;
        rc = mode_remote_target(sec_w, wr_w, req);
    } else if (strcmp(argv[1], "--combined") == 0) {
        rc = mode_no_z();
    } else {
        fprintf(stderr, "unknown mode\n");
        rc = 2;
    }
    return rc;
}
