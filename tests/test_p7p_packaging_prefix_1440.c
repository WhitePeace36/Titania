/*
 * Phase 7.4 regression test: Packaging & Prefix Tooling
 *   --hold                 Write C:\p7p_ready.txt and sleep (used to verify --kill-prefix / --reset-prefix)
 *   --no-z                 Verify Z: is omitted/blocked while C: and launched .exe dir remain accessible
 *   --landlock WINPATH     Verify C: read/write works while Landlock blocks reading/writing outside prefix
 *   --combined             Verify --no-z-drive + --sandbox work together cleanly
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;

static void check(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s (gle=%lu)\n", msg, (unsigned long)GetLastError());
        fails++;
    }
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

    SetLastError(0);
    HANDLE hz = CreateFileW(L"Z:\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD gle_z = GetLastError();
    check(hz == INVALID_HANDLE_VALUE && gle_z == ERROR_PATH_NOT_FOUND, "CreateFileW(Z:\\etc\\passwd) fails with ERROR_PATH_NOT_FOUND");
    if (hz != INVALID_HANDLE_VALUE) CloseHandle(hz);

    SetLastError(0);
    HANDLE hzv = CreateFileW(L"\\\\?\\Z:\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD gle_zv = GetLastError();
    check(hzv == INVALID_HANDLE_VALUE && gle_zv == ERROR_PATH_NOT_FOUND, "CreateFileW(\\\\?\\Z:\\etc\\passwd) fails with ERROR_PATH_NOT_FOUND");
    if (hzv != INVALID_HANDLE_VALUE) CloseHandle(hzv);

    SetLastError(0);
    HANDLE hu = CreateFileW(L"\\\\?\\unix\\etc\\passwd", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(hu == INVALID_HANDLE_VALUE, "CreateFileW(\\\\?\\unix\\etc\\passwd) fails when Z: disabled");
    if (hu != INVALID_HANDLE_VALUE) CloseHandle(hu);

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

static void to_wide(const char *s, WCHAR *out, int cap)
{
    if (!s || !cap) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap);
    if (n <= 0) out[0] = 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        /* Default smoke test: verify C: read/write works. */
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
    } else if (strcmp(argv[1], "--combined") == 0) {
        rc = mode_no_z();
    } else {
        fprintf(stderr, "unknown mode\n");
        rc = 2;
    }
    return rc;
}
