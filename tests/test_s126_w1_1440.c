/*
 * Sweep 126 Wave 1 regression test (Win11 26100 parity):
 *   S126-OPEN-1 (S126-RP-01): GetFullPathNameW =X: drive-current-dir existence & trailing '\'
 *   S126-OPEN-2 (S126-RP-04): ExpandEnvironmentStringsW/A closing '%' after unknown / '%% '
 *   S126-OPEN-4 (S126-RP-03): LoadStringA missing ID with cchBufferMax == 0 -> 0 (LastError 1814)
 *   S126-OPEN-7 (S126-RP-11): StrFromTimeIntervalW/A(buf, 0, ...) preserves buf, returns lstrlen(buf)
 *   S126-OPEN-8 (S126-WO-21): EnumThreadWindows(bad_tid, ...) returns TRUE + LastError 87
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef int (WINAPI *str_ti_w_fn)(LPWSTR, UINT, DWORD, int);
typedef int (WINAPI *str_ti_a_fn)(LPSTR, UINT, DWORD, int);

static void test_s126_open1_drive_env(void)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH], sub[MAX_PATH], fpath[MAX_PATH], old_cwd[MAX_PATH];
    WCHAR buf[MAX_PATH], *fp = NULL;
    DWORD n;

    n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed (%lu)", n);
    wsprintfW(root, L"%ls\\s126w1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(sub, L"%ls\\s126sub", root);
    wsprintfW(fpath, L"%ls\\s126file.txt", root);

    CreateDirectoryW(root, NULL);
    CHECK(CreateDirectoryW(sub, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir sub failed");
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create regular file failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    CHECK(DefineDosDeviceW(0, L"V:", root), "DefineDosDeviceW V: failed (%lu)", GetLastError());
    CHECK(SetCurrentDirectoryW(L"C:\\Windows"), "SetCurrentDirectoryW C:\\Windows failed");

    /* Existing dir on mounted V: */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:\\s126sub"), "set =V: existing");
    fp = NULL;
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\s126sub\\file.txt") && !wcscmp(buf, L"V:\\s126sub\\file.txt") && fp && !wcscmp(fp, L"file.txt"),
          "vex got '%ls' fp='%ls'", buf, fp ? fp : L"(null)");

    n = GetFullPathNameW(L"V:sub2\\f.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\s126sub\\sub2\\f.txt") && !wcscmp(buf, L"V:\\s126sub\\sub2\\f.txt"),
          "vex2 got '%ls'", buf);

    /* Existing dir with trailing backslash -> V:\s126sub\\file.txt (Win11 26100 S126-RP-01) */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:\\s126sub\\"), "set =V: trailing");
    fp = NULL;
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\s126sub\\\\file.txt") && !wcscmp(buf, L"V:\\s126sub\\\\file.txt") && fp && !wcscmp(fp, L"file.txt"),
          "vtr got '%ls' fp='%ls'", buf, fp ? fp : L"(null)");

    /* Root V:\ (len == 3) does NOT double backslash */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:\\"), "set =V: root");
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\file.txt") && !wcscmp(buf, L"V:\\file.txt"),
          "vroot got '%ls'", buf);

    /* Non-existent dir on mounted V: falls back to V:\ */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:\\nosub"), "set =V: nosub");
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\file.txt") && !wcscmp(buf, L"V:\\file.txt"),
          "vno got '%ls'", buf);

    /* Regular file (not a directory) on mounted V: falls back to V:\ */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:\\s126file.txt"), "set =V: file");
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\file.txt") && !wcscmp(buf, L"V:\\file.txt"),
          "vfile got '%ls'", buf);

    /* Drive-relative =V: value must not recurse and must fall back to V:\ */
    CHECK(SetEnvironmentVariableW(L"=V:", L"V:s126sub"), "set =V: relative");
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\file.txt") && !wcscmp(buf, L"V:\\file.txt"),
          "vrel got '%ls'", buf);

    /* Deleted =V: falls back to V:\ */
    CHECK(SetEnvironmentVariableW(L"=V:", NULL), "del =V:");
    n = GetFullPathNameW(L"V:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"V:\\file.txt") && !wcscmp(buf, L"V:\\file.txt"),
          "vdel got '%ls'", buf);

    /* Unmounted Q: falls back to Q:\ */
    CHECK(SetEnvironmentVariableW(L"=Q:", L"Q:\\sub"), "set =Q:");
    n = GetFullPathNameW(L"Q:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"Q:\\file.txt") && !wcscmp(buf, L"Q:\\file.txt"),
          "qex got '%ls'", buf);
    SetEnvironmentVariableW(L"=Q:", NULL);

    /* Switch CWD to V:\ and test =C: existing vs non-existent */
    CHECK(SetCurrentDirectoryW(L"V:\\"), "SetCurrentDirectoryW V:\\ failed");
    CHECK(SetEnvironmentVariableW(L"=C:", L"C:\\Windows"), "set =C: existing");
    n = GetFullPathNameW(L"C:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"C:\\Windows\\file.txt") && !wcscmp(buf, L"C:\\Windows\\file.txt"),
          "cex got '%ls'", buf);

    CHECK(SetEnvironmentVariableW(L"=C:", L"C:\\NoSuchDir_S126W1"), "set =C: missing");
    n = GetFullPathNameW(L"C:file.txt", MAX_PATH, buf, &fp);
    CHECK(n == wcslen(L"C:\\file.txt") && !wcscmp(buf, L"C:\\file.txt"),
          "cno got '%ls'", buf);

    SetEnvironmentVariableW(L"=C:", NULL);
    SetCurrentDirectoryW(old_cwd);
    DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"V:", NULL);
    DeleteFileW(fpath);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(root);
}

static void test_s126_open2_expand_env(void)
{
    WCHAR wb[128];
    char ab[128];
    DWORD r;

    SetEnvironmentVariableW(L"NO_SUCH_S126", NULL);
    CHECK(SetEnvironmentVariableW(L"S126_ENV_T", L"hello"), "set S126_ENV_T");

    r = ExpandEnvironmentStringsW(L"%NO_SUCH_S126% %% %S126_ENV_T%", wb, 128);
    CHECK(r == 24 && !wcscmp(wb, L"%NO_SUCH_S126% %% hello"),
          "ExpandW %% + var: r=%lu '%ls'", r, wb);

    r = ExpandEnvironmentStringsA("%NO_SUCH_S126% %% %S126_ENV_T%", ab, 128);
    CHECK(r == 24 && !strcmp(ab, "%NO_SUCH_S126% %% hello"),
          "ExpandA %% + var: r=%lu '%s'", r, ab);

    r = ExpandEnvironmentStringsW(L"%NO_SUCH_S126%S126_ENV_T%", wb, 128);
    CHECK(r == 19 && !wcscmp(wb, L"%NO_SUCH_S126hello"),
          "ExpandW shared %%: r=%lu '%ls'", r, wb);

    r = ExpandEnvironmentStringsA("%NO_SUCH_S126%S126_ENV_T%", ab, 128);
    CHECK(r == 19 && !strcmp(ab, "%NO_SUCH_S126hello"),
          "ExpandA shared %%: r=%lu '%s'", r, ab);

    r = ExpandEnvironmentStringsW(L"%NO_SUCH_S126%%S126_ENV_T%", wb, 128);
    CHECK(r == 20 && !wcscmp(wb, L"%NO_SUCH_S126%hello"),
          "ExpandW double %%: r=%lu '%ls'", r, wb);

    r = ExpandEnvironmentStringsW(L"%%S126_ENV_T%%", wb, 128);
    CHECK(r == 8 && !wcscmp(wb, L"%hello%"),
          "ExpandW wrap %%%%: r=%lu '%ls'", r, wb);

    r = ExpandEnvironmentStringsW(L"%% %S126_ENV_T%", wb, 128);
    CHECK(r == 9 && !wcscmp(wb, L"%% hello"),
          "ExpandW leading %% : r=%lu '%ls'", r, wb);

    SetEnvironmentVariableW(L"S126_ENV_T", NULL);
}

static void test_s126_open4_loadstringa(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32 handle");
    if (!u32) return;

    char buf[64];
    /* Found string ID 2 ("Error") with cchBufferMax == 0 -> -1, buf & LastError untouched */
    buf[0] = 'X'; buf[1] = 'Y';
    SetLastError(0x1234);
    int r = LoadStringA(u32, 2, buf, 0);
    CHECK(r == -1 && GetLastError() == 0x1234 && buf[0] == 'X',
          "LoadStringA found n=0: r=%d le=%lu b0=%d", r, GetLastError(), (unsigned char)buf[0]);

    /* Missing string ID 65432 with cchBufferMax == 0 -> 0, LastError 1814, buf untouched */
    buf[0] = 'X'; buf[1] = 'Y';
    SetLastError(0x1234);
    r = LoadStringA(u32, 65432, buf, 0);
    CHECK(r == 0 && GetLastError() == 1814 && buf[0] == 'X',
          "LoadStringA miss n=0: r=%d le=%lu b0=%d", r, GetLastError(), (unsigned char)buf[0]);

    /* Missing string ID 65432 with cchBufferMax > 0 -> 0, LastError 1814, buf[0] == 0 */
    buf[0] = 'X'; buf[1] = 'Y';
    SetLastError(0x1234);
    r = LoadStringA(u32, 65432, buf, 16);
    CHECK(r == 0 && GetLastError() == 1814 && buf[0] == 0,
          "LoadStringA miss n=16: r=%d le=%lu b0=%d", r, GetLastError(), (unsigned char)buf[0]);

    /* NULL buf with cchBufferMax == 0 */
    r = LoadStringA(u32, 65432, NULL, 0);
    CHECK(r == 0, "LoadStringA miss NULL n=0: r=%d", r);
}

static void test_s126_open7_time_interval(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi.dll");
    if (!shl) return;

    str_ti_w_fn pW = (str_ti_w_fn)GetProcAddress(shl, "StrFromTimeIntervalW");
    str_ti_a_fn pA = (str_ti_a_fn)GetProcAddress(shl, "StrFromTimeIntervalA");
    CHECK(pW && pA, "GetProcAddress StrFromTimeIntervalW/A");
    if (!pW || !pA) { FreeLibrary(shl); return; }

    WCHAR wb[64];
    int r = pW(wb, 64, 65000, 3);
    CHECK(r == 12 && !wcscmp(wb, L" 1 min 5 sec"), "StrFromTimeIntervalW init r=%d '%ls'", r, wb);
    r = pW(wb, 0, 1000, 3);
    CHECK(r == 12 && !wcscmp(wb, L" 1 min 5 sec"), "StrFromTimeIntervalW cch=0 r=%d '%ls'", r, wb);
    wb[0] = 0;
    CHECK(pW(wb, 0, 1000, 3) == 0 && wb[0] == 0, "StrFromTimeIntervalW empty cch=0");

    char ab[64];
    r = pA(ab, 64, 65000, 3);
    CHECK(r == 12 && !strcmp(ab, " 1 min 5 sec"), "StrFromTimeIntervalA init r=%d '%s'", r, ab);
    r = pA(ab, 0, 1000, 3);
    CHECK(r == 12 && !strcmp(ab, " 1 min 5 sec"), "StrFromTimeIntervalA cch=0 r=%d '%s'", r, ab);
    ab[0] = 0;
    CHECK(pA(ab, 0, 1000, 3) == 0 && ab[0] == 0, "StrFromTimeIntervalA empty cch=0");

    /* Safe probing: bad low pointer, unmapped page, and read-only page with cch == 0 */
    CHECK(pW((LPWSTR)(uintptr_t)0x1234, 0, 1000, 3) == 0, "StrFromTimeIntervalW bad_ptr cch=0");
    CHECK(pA((LPSTR)(uintptr_t)0x1234, 0, 1000, 3) == 0, "StrFromTimeIntervalA bad_ptr cch=0");
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc");
    if (pg) {
        wcscpy((WCHAR *)pg, L"hello");
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
        CHECK(pW((LPWSTR)pg, 0, 1000, 3) == 5, "StrFromTimeIntervalW RO cch=0");
        CHECK(pW((LPWSTR)pg, 16, 1000, 3) == 0, "StrFromTimeIntervalW RO cch=16");
        VirtualFree(pg, 0, MEM_RELEASE);
        CHECK(pW((LPWSTR)pg, 0, 1000, 3) == 0, "StrFromTimeIntervalW unmapped cch=0");
        CHECK(pA((LPSTR)pg, 0, 1000, 3) == 0, "StrFromTimeIntervalA unmapped cch=0");
    }

    FreeLibrary(shl);
}

static BOOL CALLBACK count_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}

static DWORD WINAPI wait_ev_thread(void *arg)
{
    WaitForSingleObject((HANDLE)arg, 5000);
    return 0;
}

static void test_s126_open8_enum_thread_windows(void)
{
    int cnt = 0;
    BOOL ok;

    SetLastError(0x1234);
    ok = EnumThreadWindows(0x7FFFFFF0u, count_cb, (LPARAM)&cnt);
    CHECK(ok && cnt == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumThreadWindows(0x7FFFFFF0) ok=%d cnt=%d le=%lu", ok, cnt, GetLastError());

    SetLastError(0x1234);
    ok = EnumThreadWindows((DWORD)-1, count_cb, (LPARAM)&cnt);
    CHECK(ok && cnt == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumThreadWindows(-1) ok=%d cnt=%d le=%lu", ok, cnt, GetLastError());

    SetLastError(0x1234);
    ok = EnumThreadWindows(0, count_cb, (LPARAM)&cnt);
    CHECK(ok && cnt == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumThreadWindows(0) ok=%d cnt=%d le=%lu", ok, cnt, GetLastError());

    /* Live worker thread with 0 windows -> TRUE, LastError preserved */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, wait_ev_thread, ev, 0, &tid);
    CHECK(th != NULL && tid != 0, "CreateThread");
    if (th) {
        cnt = 0;
        SetLastError(0x1234);
        ok = EnumThreadWindows(tid, count_cb, (LPARAM)&cnt);
        CHECK(ok && cnt == 0 && GetLastError() == 0x1234,
              "EnumThreadWindows(live empty) ok=%d cnt=%d le=%lu", ok, cnt, GetLastError());
        SetEvent(ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        /* Ended thread -> TRUE, LastError 87 */
        cnt = 0;
        SetLastError(0x1234);
        ok = EnumThreadWindows(tid, count_cb, (LPARAM)&cnt);
        CHECK(ok && cnt == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnumThreadWindows(ended) ok=%d cnt=%d le=%lu", ok, cnt, GetLastError());
    }
    if (ev) CloseHandle(ev);
}

int main(void)
{
    test_s126_open1_drive_env();
    test_s126_open2_expand_env();
    test_s126_open4_loadstringa();
    test_s126_open7_time_interval();
    test_s126_open8_enum_thread_windows();
    if (g_fails) {
        printf("TEST_S126_W1_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S126_W1_1440 OK\n");
    return 0;
}
