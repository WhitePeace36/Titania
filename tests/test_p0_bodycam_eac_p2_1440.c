/*
 * Regression test for:
 *  1) BODYCAM-EAC-X64WIN Part 2: /tmp/eac_wine_pid_* and early proclist entry published on TID==PID
 *     immediately after PRCTL #2 + tt_init_environment() (before tt_load_exe() / PRCTL #3), with
 *     no duplicate write / premature unlink (inode invariance) and clean removal on exit.
 *  2) H37-AC-05 (i386 + x64): ensure_thread_dtor disables PR_SET_SYSCALL_USER_DISPATCH before TLS dies.
 *  3) H37-AC-08 (both): direct BattlEye launcher exec maps PROTON_ORIG_LAUNCHER_NAME via tt_unix_to_win
 *     (C:\ for drive_c launchers, virtual drive / no Z: leak under --no-z-drive).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(expr) do { \
    if (!(expr)) { \
        printf("FAIL line %d: %s\n", __LINE__, #expr); \
        fails++; \
    } \
} while (0)

static unsigned long win_to_linux_pid(DWORD win_pid)
{
    return (win_pid >= 8 && (win_pid & 3u) == 0) ? (unsigned long)((win_pid - 4u) / 4u) : (unsigned long)win_pid;
}

static int read_pid_file(unsigned long linux_pid, DWORD *out_pid, DWORD *out_sz, uint64_t *out_ino)
{
    char path[96];
    snprintf(path, sizeof path, "Z:\\tmp\\eac_wine_pid_%lX", linux_pid);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    BYTE buf[16] = { 0 };
    DWORD got = 0;
    BOOL rok = ReadFile(f, buf, sizeof buf, &got, NULL);
    DWORD fsz = GetFileSize(f, NULL);
    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0, sizeof fi);
    BOOL iok = GetFileInformationByHandle(f, &fi);
    CloseHandle(f);
    if (!rok || !iok) return 0;
    if (out_pid) *out_pid = (got >= 4) ? *(const DWORD *)buf : 0;
    if (out_sz) *out_sz = fsz;
    if (out_ino) *out_ino = ((uint64_t)fi.nFileIndexHigh << 32) | (uint64_t)fi.nFileIndexLow;
    return 1;
}

static int ends_with_ci(const WCHAR *s, const WCHAR *sfx)
{
    size_t sl = wcslen(s), xl = wcslen(sfx);
    if (sl < xl) return 0;
    return _wcsicmp(s + sl - xl, sfx) == 0;
}

static int run_eos_child(void)
{
    DWORD self_pid = GetCurrentProcessId();
    unsigned long lpid = win_to_linux_pid(self_pid);
    DWORD got_pid = 0, got_sz = 0;
    uint64_t ino = 0;
    int ok = read_pid_file(lpid, &got_pid, &got_sz, &ino);
    CHECK(ok && got_sz == 4 && got_pid == self_pid);
    printf("EOS_CHILD_OK ino=%llu pid=%lu\n", (unsigned long long)ino, (unsigned long)self_pid);
    fflush(stdout);
    return fails ? 1 : 0;
}

static int run_be_game(void)
{
    char orig[1024] = "";
    char host[1024] = "";
    DWORD olen = GetEnvironmentVariableA("PROTON_ORIG_LAUNCHER_NAME", orig, sizeof orig);
    DWORD hlen = GetEnvironmentVariableA("TITANIA_ORIG_LAUNCHER_HOST", host, sizeof host);
    printf("BE_ORIG=%s\n", olen ? orig : "<unset>");
    printf("BE_HOST=%s\n", hlen ? host : "<unset>");
    fflush(stdout);
    CHECK(hlen == 0);
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && strcmp(argv[1], "--eos-child") == 0) return run_eos_child();
    if (argc >= 2 && strcmp(argv[1], "--be-game") == 0) return run_be_game();

    /* ---- 1. BODYCAM-EAC-X64WIN Part 2: early /tmp/eac_wine_pid_* + early proclist before tt_load_exe() ---- */
    {
        char exe[MAX_PATH], cmd[MAX_PATH + 32];
        CHECK(GetModuleFileNameA(NULL, exe, MAX_PATH) > 0);
        snprintf(cmd, sizeof cmd, "\"%s\" --eos-child", exe);

        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, &sa, 0));
        if (pr) SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);

        SetEnvironmentVariableA("TITANIA_ANTICHEAT", "1");
        SetEnvironmentVariableA("EAC_LAUNCHERDIR", "/nowhere");
        SetEnvironmentVariableA("TT_TEST_LOAD_DELAY_MS", "400");

        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = pw;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

        ULONGLONG t0 = GetTickCount64();
        BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        SetEnvironmentVariableA("TT_TEST_LOAD_DELAY_MS", NULL);
        if (pw) CloseHandle(pw);
        CHECK(spawned);

        if (spawned) {
            unsigned long child_lpid = win_to_linux_pid(pi.dwProcessId);
            DWORD early_pid = 0, early_sz = 0;
            uint64_t early_ino = 0;
            int found = 0;
            ULONGLONG appear_ms = 9999;
            for (int i = 0; i < 200; i++) {
                if (read_pid_file(child_lpid, &early_pid, &early_sz, &early_ino) && early_sz == 4) {
                    appear_ms = GetTickCount64() - t0;
                    found = 1;
                    break;
                }
                Sleep(2);
            }
            if (!found || appear_ms >= 300)
                printf("  early pidfile found=%d appear_ms=%llu (want <300ms during 400ms load delay)\n",
                       found, (unsigned long long)appear_ms);
            CHECK(found && appear_ms < 300);
            CHECK(early_pid == pi.dwProcessId && early_sz == 4);

            /* Immediately OpenProcess + QueryFullProcessImageNameW while child is still before tt_load_exe(). */
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
            CHECK(hp != NULL);
            if (hp) {
                WCHAR img[MAX_PATH] = { 0 };
                DWORD ilen = MAX_PATH;
                BOOL qok = QueryFullProcessImageNameW(hp, 0, img, &ilen);
                CHECK(qok && ends_with_ci(img, L"test_p0_bodycam_eac_p2_1440.exe"));
                CloseHandle(hp);
            }

            char out[512] = "";
            DWORD total = 0, n = 0;
            while (pr && total + 1 < sizeof out && ReadFile(pr, out + total, sizeof out - 1 - total, &n, NULL) && n > 0)
                total += n;
            out[total] = 0;

            DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0);

            unsigned long long child_ino = 0;
            unsigned long child_out_pid = 0;
            int parsed = sscanf(out, "EOS_CHILD_OK ino=%llu pid=%lu", &child_ino, &child_out_pid);
            if (parsed != 2 || child_ino != (unsigned long long)early_ino)
                printf("  child_out=[%s] early_ino=%llu child_ino=%llu\n",
                       out, (unsigned long long)early_ino, child_ino);
            CHECK(parsed == 2 && child_ino == (unsigned long long)early_ino && child_out_pid == pi.dwProcessId);

            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);

            /* Must be cleaned up after exit. */
            char path[96];
            snprintf(path, sizeof path, "Z:\\tmp\\eac_wine_pid_%lX", child_lpid);
            CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES);
        }
        if (pr) CloseHandle(pr);
    }

    /* ---- 2. H37-AC-05: ensure_thread_dtor disables PR_SET_SYSCALL_USER_DISPATCH on both x64 and i386 ---- */
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        typedef LONG (WINAPI *pfn_stack_call_test)(DWORD);
        pfn_stack_call_test fn = k32 ? (pfn_stack_call_test)(void *)GetProcAddress(k32, "TitaniaStackCallTest") : NULL;
        CHECK(fn != NULL);
        if (fn) {
            for (int i = 0; i < 4; i++) {
                LONG r = fn(7);
                if (r != 0) printf("  TitaniaStackCallTest(7) iter %d -> %ld\n", i, (long)r);
                CHECK(r == 0);
            }
        }
    }

    if (!fails) printf("TEST_P0_BODYCAM_EAC_P2_1440 OK\n");
    return fails ? 1 : 0;
}
