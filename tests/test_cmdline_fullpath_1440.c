/*
 * Regression test for Linux /proc/<pid>/cmdline full-path .exe preservation:
 * 1. Direct launch with relative exe + long args prioritizes full Windows path over crowding out.
 * 2. Direct launch with short relative exe + no args safely falls back to basename without
 *    overrunning into /proc/self/environ.
 * 3. Static wine*-preloader launch reclaims zeroed shifted argv slack up to envp[0].
 * 4. CreateProcess children on Z: and C: with short/relative lpCommandLine + long args preserve
 *    the full Windows .exe path (.EXE -> .exe normalized) + all args in /proc/<pid>/cmdline
 *    while keeping GetCommandLineA() semantics intact.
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

static char *slurp_file(const char *path, DWORD *out_len)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD cap = 8192, len = 0, got = 0;
    char *buf = (char *)malloc(cap + 2);
    if (!buf) { CloseHandle(f); return NULL; }
    while (ReadFile(f, buf + len, cap - len, &got, NULL) && got > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap + 2);
            if (!nb) { free(buf); CloseHandle(f); return NULL; }
            buf = nb;
        }
    }
    CloseHandle(f);
    buf[len] = 0;
    buf[len + 1] = 0;
    if (out_len) *out_len = len;
    return buf;
}

static void expected_full_exe(char *out, size_t cap)
{
    DWORD n = GetModuleFileNameA(NULL, out, (DWORD)cap);
    CHECK(n > 0 && n < cap);
    if (n >= 4 && _stricmp(out + n - 4, ".exe") == 0)
        memcpy(out + n - 4, ".exe", 4);
}

static const char *path_base(const char *p)
{
    const char *s = p;
    for (; *p; p++)
        if (*p == '\\' || *p == '/') s = p + 1;
    return s;
}

static void check_comm_matches_base(const char *full_exe)
{
    DWORD mlen = 0;
    char *comm = slurp_file("Z:\\proc\\self\\comm", &mlen);
    CHECK(comm != NULL && mlen > 0);
    if (comm && mlen > 0) {
        if (comm[mlen - 1] == '\n') comm[mlen - 1] = 0;
        char want[16];
        snprintf(want, sizeof want, "%.15s", path_base(full_exe));
        if (strcmp(comm, want) != 0)
            printf("  comm='%s' (want '%s')\n", comm, want);
        CHECK(strcmp(comm, want) == 0);
    }
    free(comm);
}

static void check_cmdline_exact(const char *want_arg0, int n_args, const char *const *want_args, int check_no_extra)
{
    DWORD clen = 0;
    char *cmdl = slurp_file("Z:\\proc\\self\\cmdline", &clen);
    CHECK(cmdl != NULL && clen > 0);
    if (cmdl && clen > 0) {
        if (strcmp(cmdl, want_arg0) != 0)
            printf("  cmdline[0]='%s' (want '%s')\n", cmdl, want_arg0);
        CHECK(strcmp(cmdl, want_arg0) == 0);
        size_t pos = strlen(cmdl) + 1;
        for (int i = 0; i < n_args; i++) {
            if (pos >= clen || strcmp(cmdl + pos, want_args[i]) != 0)
                printf("  cmdline[%d]='%s' (want '%s')\n", i + 1, pos < clen ? cmdl + pos : "<eof>", want_args[i]);
            CHECK(pos < clen && strcmp(cmdl + pos, want_args[i]) == 0);
            if (pos < clen) pos += strlen(cmdl + pos) + 1;
        }
        if (check_no_extra) {
            int extra = 0;
            while (pos < clen) {
                if (cmdl[pos] != '\0') { extra = 1; break; }
                pos++;
            }
            if (extra) printf("  unexpected trailing cmdline arg: '%s'\n", cmdl + pos);
            CHECK(!extra);
        }
    }
    free(cmdl);
}

static int run_child(const char *app, const char *cmd_const, const char *cwd, const char *mode)
{
    char old_mode[64] = "";
    DWORD had_mode = GetEnvironmentVariableA("TT_CMD_MODE", old_mode, sizeof old_mode);
    SetEnvironmentVariableA("TT_CMD_MODE", mode);

    char cmd[2048];
    if (cmd_const) snprintf(cmd, sizeof cmd, "%s", cmd_const);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(app, cmd_const ? cmd : NULL, NULL, NULL, FALSE, 0, NULL, cwd, &si, &pi);

    SetEnvironmentVariableA("TT_CMD_MODE", had_mode ? old_mode : NULL);

    if (!ok) {
        printf("  CreateProcessA(%s, %s) failed: %lu\n",
               app ? app : "(null)", cmd_const ? cmd_const : "(null)", (unsigned long)GetLastError());
        return -1;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char full_exe[MAX_PATH * 2];
    expected_full_exe(full_exe, sizeof full_exe);

    char mode[64] = "";
    if (GetEnvironmentVariableA("TT_CMD_MODE", mode, sizeof mode) > 0) {
        if (strcmp(mode, "flag") == 0) {
            CHECK(strchr(full_exe, '\\') != NULL);
            check_cmdline_exact(full_exe, 0, NULL, 1);
            check_comm_matches_base(full_exe);
            CHECK(strcmp(GetCommandLineA(), "-flag_only") == 0);
            return fails ? 1 : 0;
        }
        if (strcmp(mode, "empty") == 0) {
            CHECK(strchr(full_exe, '\\') != NULL);
            check_cmdline_exact(full_exe, 0, NULL, 1);
            check_comm_matches_base(full_exe);
            CHECK(strcmp(GetCommandLineA(), "") == 0);
            return fails ? 1 : 0;
        }
    }

    if (argc >= 2 && strcmp(argv[1], "--direct-long-args") == 0) {
        /* Relative exe + long args: full Windows path MUST win over crowding out by args. */
        CHECK(full_exe[1] == ':' && full_exe[2] == '\\');
        DWORD clen = 0;
        char *cmdl = slurp_file("Z:\\proc\\self\\cmdline", &clen);
        CHECK(cmdl != NULL && clen > 0);
        if (cmdl && clen > 0) {
            if (strcmp(cmdl, full_exe) != 0)
                printf("  direct-long-args cmdline[0]='%s' (want '%s')\n", cmdl, full_exe);
            CHECK(strcmp(cmdl, full_exe) == 0);
            /* Any args that fit after full_exe must match verbatim (never partial/torn). */
            size_t pos = strlen(cmdl) + 1;
            int idx = 1;
            while (pos < clen && cmdl[pos] != '\0') {
                CHECK(idx < argc && strcmp(cmdl + pos, argv[idx]) == 0);
                pos += strlen(cmdl + pos) + 1;
                idx++;
            }
        }
        free(cmdl);
        check_comm_matches_base(full_exe);
        if (!fails) printf("DIRECT_LONG_ARGS OK\n");
        return fails ? 1 : 0;
    }

    if (argc >= 3 && strcmp(argv[1], "--preloader-slack") == 0) {
        /* Launched under wine*-preloader with slack reclaimed from shifted-off preloader arg0. */
        const char *want_args[2] = { argv[1], argv[2] };
        CHECK(full_exe[1] == ':' && full_exe[2] == '\\');
        check_cmdline_exact(full_exe, 2, want_args, 1);
        check_comm_matches_base(full_exe);
        if (!fails) printf("PRELOADER_SLACK OK\n");
        return fails ? 1 : 0;
    }

    if (argc == 1) {
        char sent[64] = "";
        if (GetEnvironmentVariableA("TT_CMDLINE_FALLBACK_TEST", sent, sizeof sent) > 0) {
            /* Short relative path with no args where even full_arg0 exceeds orig_argv_span:
             * must fall back cleanly to basename without clobbering /proc/self/environ. */
            const char *base = path_base(full_exe);
            check_cmdline_exact(base, 0, NULL, 1);
            check_comm_matches_base(full_exe);
            DWORD elen = 0;
            char *envbuf = slurp_file("Z:\\proc\\self\\environ", &elen);
            CHECK(envbuf != NULL && elen > 0);
            int found = 0;
            if (envbuf) {
                for (size_t p = 0; p < elen; p += strlen(envbuf + p) + 1) {
                    if (strcmp(envbuf + p, "TT_CMDLINE_FALLBACK_TEST=ok_1440") == 0) { found = 1; break; }
                }
            }
            CHECK(found);
            free(envbuf);
            if (!fails) printf("SHORT_FALLBACK OK\n");
            return fails ? 1 : 0;
        }
    }

    if (argc >= 4 && strcmp(argv[1], "--child-check") == 0) {
        const char *want_args[3] = { argv[1], argv[2], argv[3] };
        CHECK(full_exe[1] == ':' && full_exe[2] == '\\');
        check_cmdline_exact(full_exe, 3, want_args, 1);
        check_comm_matches_base(full_exe);
        char want_win_cmd[2048] = "";
        if (GetEnvironmentVariableA("TT_EXPECT_WIN_CMD", want_win_cmd, sizeof want_win_cmd) > 0) {
            if (strcmp(GetCommandLineA(), want_win_cmd) != 0)
                printf("  GetCommandLineA()='%s' (want '%s')\n", GetCommandLineA(), want_win_cmd);
            CHECK(strcmp(GetCommandLineA(), want_win_cmd) == 0);
        }
        return fails ? 1 : 0;
    }

    /* Main suite: self full-path + CreateProcess children on Z: and C: */
    CHECK(full_exe[1] == ':' && full_exe[2] == '\\');
    if (argc >= 3) {
        const char *want_self[2] = { argv[1], argv[2] };
        check_cmdline_exact(full_exe, 2, want_self, 1);
    }
    check_comm_matches_base(full_exe);

    char self_path[MAX_PATH * 2];
    DWORD sl = GetModuleFileNameA(NULL, self_path, sizeof self_path);
    CHECK(sl > 0 && sl < sizeof self_path);

    char z_dir[MAX_PATH], z_exe[MAX_PATH];
    snprintf(z_dir, sizeof z_dir, "Z:\\tmp\\cmdline_fp_z_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(z_dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    snprintf(z_exe, sizeof z_exe, "%s\\Z_CHILD.EXE", z_dir);
    CHECK(CopyFileA(self_path, z_exe, FALSE));

    char tmpdir[MAX_PATH], c_dir[MAX_PATH], c_exe[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0);
    snprintf(c_dir, sizeof c_dir, "%scmdline_fp_c_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(c_dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    snprintf(c_exe, sizeof c_exe, "%s\\C_CHILD.EXE", c_dir);
    CHECK(CopyFileA(self_path, c_exe, FALSE));

    const char *long_a = "--long-alpha=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const char *long_b = "--long-beta=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    char cmd[1024];

    /* 1. Z: child with short relative arg0 + long args (explicit lpApplicationName) */
    snprintf(cmd, sizeof cmd, "z_child.exe --child-check %s %s", long_a, long_b);
    SetEnvironmentVariableA("TT_EXPECT_WIN_CMD", cmd);
    CHECK(run_child(z_exe, cmd, NULL, NULL) == 0);

    /* 2. Z: child with lpApplicationName == NULL + relative exe resolved from parent cwd + long args */
    {
        char old_cwd[MAX_PATH * 2] = "";
        DWORD old_cwd_len = GetCurrentDirectoryA(sizeof old_cwd, old_cwd);
        CHECK(old_cwd_len > 0 && old_cwd_len < sizeof old_cwd);
        CHECK(SetCurrentDirectoryA(z_dir));
        snprintf(cmd, sizeof cmd, "Z_CHILD.EXE --child-check %s %s", long_a, long_b);
        SetEnvironmentVariableA("TT_EXPECT_WIN_CMD", cmd);
        CHECK(run_child(NULL, cmd, NULL, NULL) == 0);
        if (old_cwd_len > 0) SetCurrentDirectoryA(old_cwd);
    }

    /* 3. Z: child with quoted arg0 + quoted space arg */
    snprintf(cmd, sizeof cmd, "\"Z_CHILD.EXE\" --child-check \"hello world with spaces\" %s", long_b);
    SetEnvironmentVariableA("TT_EXPECT_WIN_CMD", cmd);
    CHECK(run_child(z_exe, cmd, NULL, NULL) == 0);

    /* 4. C: child with short relative arg0 + long args */
    snprintf(cmd, sizeof cmd, "c_child.exe --child-check %s %s", long_a, long_b);
    SetEnvironmentVariableA("TT_EXPECT_WIN_CMD", cmd);
    CHECK(run_child(c_exe, cmd, NULL, NULL) == 0);

    /* 5. C: child with flag-only lpCommandLine */
    SetEnvironmentVariableA("TT_EXPECT_WIN_CMD", NULL);
    CHECK(run_child(c_exe, "-flag_only", NULL, "flag") == 0);

    /* 6. Z: child with empty lpCommandLine */
    CHECK(run_child(z_exe, "", NULL, "empty") == 0);

    DeleteFileA(z_exe);
    RemoveDirectoryA(z_dir);
    DeleteFileA(c_exe);
    RemoveDirectoryA(c_dir);

    if (fails) {
        printf("TEST_CMDLINE_FULLPATH_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_CMDLINE_FULLPATH_1440 OK\n");
    return 0;
}
