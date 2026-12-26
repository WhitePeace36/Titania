/*
 * Regression test for:
 * 1. ananicy-cpp-lunar & ananicy-rules process identity (/proc/self/cmdline + /proc/self/comm)
 * 2. Per-program Wayland app_id (SteamAppId / SteamGameId / sanitized .exe basename)
 * 3. Embedded PE RT_GROUP_ICON fallback for Wayland xdg_toplevel_icon_v1
 * 4. H17B-12: destroyed tt_wl_window guard in tt_wl_set_icon and tt_wl_set_owner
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

typedef int (WINAPI *wl_hints_t)(HWND, int);
typedef int (WINAPI *wl_appid_t)(char *, int);

static wl_hints_t p_hints;
static wl_appid_t p_appid;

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

/* Exact ananicy-cpp-lunar get_command_from_pid() extraction from /proc/<pid>/cmdline[0]. */
static const char *ananicy_extract_cmd(const char *arg0)
{
    size_t len = strlen(arg0);
    int ends_exe = (len >= 4 && memcmp(arg0 + len - 4, ".exe", 4) == 0);
    const char *last = NULL;
    for (const char *p = arg0; *p; p++) {
        if (*p == '/' || (ends_exe && *p == '\\')) last = p;
    }
    return last ? last + 1 : arg0;
}

static void check_cmdline_comm(const char *want_cmd, const char *want_comm,
                               const char *want_arg1, const char *want_arg2)
{
    DWORD clen = 0, mlen = 0;
    char *cmdl = slurp_file("Z:\\proc\\self\\cmdline", &clen);
    char *comm = slurp_file("Z:\\proc\\self\\comm", &mlen);
    CHECK(cmdl != NULL && clen > 0);
    CHECK(comm != NULL && mlen > 0);
    if (cmdl && clen > 0) {
        const char *extracted = ananicy_extract_cmd(cmdl);
        if (strcmp(extracted, want_cmd) != 0) {
            printf("  cmdline[0]='%s' -> extracted='%s' (expected '%s')\n", cmdl, extracted, want_cmd);
        }
        CHECK(strcmp(extracted, want_cmd) == 0);
        size_t pos = strlen(cmdl) + 1;
        if (want_arg1) {
            CHECK(pos < clen && strcmp(cmdl + pos, want_arg1) == 0);
            if (pos < clen) pos += strlen(cmdl + pos) + 1;
        }
        if (want_arg2) {
            CHECK(pos < clen && strcmp(cmdl + pos, want_arg2) == 0);
        }
    }
    if (comm && mlen > 0) {
        if (comm[mlen - 1] == '\n') comm[mlen - 1] = 0;
        if (strcmp(comm, want_comm) != 0) {
            printf("  comm='%s' (expected '%s')\n", comm, want_comm);
        }
        CHECK(strcmp(comm, want_comm) == 0);
    }
    free(cmdl);
    free(comm);
}

static void check_app_id(const char *want)
{
    char buf[256];
    memset(buf, 0x55, sizeof buf);
    int n = p_appid ? p_appid(buf, (int)sizeof buf) : -1;
    if (n <= 0 || strcmp(buf, want) != 0) {
        printf("  app_id='%s' (n=%d, expected '%s')\n", n > 0 ? buf : "<err>", n, want);
    }
    CHECK(n == (int)strlen(want) && strcmp(buf, want) == 0);
}

static HICON make_solid_icon(int n, DWORD argb)
{
    BITMAPV5HEADER bi;
    memset(&bi, 0, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = n;
    bi.bV5Height = -n;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    DWORD *px = NULL;
    HDC dc = GetDC(NULL);
    HBITMAP color = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!color || !px) return NULL;
    for (int i = 0; i < n * n; i++) px[i] = argb;
    HBITMAP mask = CreateBitmap(n, n, 1, 1, NULL);
    ICONINFO ii = { TRUE, 0, 0, mask, color };
    HICON h = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(mask);
    return h;
}

static int run_child_raw(const char *exe_path, char *raw_cmd,
                         const char *steam_app, const char *steam_game, const char *child_mode)
{
    char old_app[128] = "", old_game[128] = "", old_mode[64] = "";
    DWORD had_app = GetEnvironmentVariableA("SteamAppId", old_app, sizeof old_app);
    DWORD had_game = GetEnvironmentVariableA("SteamGameId", old_game, sizeof old_game);
    DWORD had_mode = GetEnvironmentVariableA("ANANICY_CHILD_MODE", old_mode, sizeof old_mode);
    SetEnvironmentVariableA("SteamAppId", steam_app);
    SetEnvironmentVariableA("SteamGameId", steam_game);
    SetEnvironmentVariableA("ANANICY_CHILD_MODE", child_mode);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(exe_path, raw_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);

    SetEnvironmentVariableA("SteamAppId", had_app ? old_app : NULL);
    SetEnvironmentVariableA("SteamGameId", had_game ? old_game : NULL);
    SetEnvironmentVariableA("ANANICY_CHILD_MODE", had_mode ? old_mode : NULL);

    if (!ok) {
        printf("  CreateProcessA(%s, %s) failed: %lu\n", exe_path, raw_cmd ? raw_cmd : "(null)", (unsigned long)GetLastError());
        return -1;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static int run_child(const char *exe_path, const char *args,
                     const char *steam_app, const char *steam_game)
{
    char cmd[MAX_PATH * 2];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe_path, args);
    return run_child_raw(exe_path, cmd, steam_app, steam_game, NULL);
}

static LRESULT CALLBACK wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_pe_icon_fallback(int wayland_mode)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"AnanicyIconPlain";
    CHECK(RegisterClassExW(&wc) != 0);

    HWND h = CreateWindowExW(0, L"AnanicyIconPlain", L"plain", WS_OVERLAPPEDWINDOW,
                             40, 40, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;

    /* Plain window (no WM_SETICON, no class hIcon): must extract embedded test.ico (16=G, 32=R, 48=B). */
    SetLastError(0x13572468u);
    int n = p_hints(h, 0x60);
    DWORD gle = GetLastError();
    CHECK(gle == 0x13572468u);
    CHECK(n >= 3);
    CHECK((DWORD)p_hints(h, 0x1010) == 0xFF00FF00u);
    CHECK((DWORD)p_hints(h, 0x1020) == 0xFFFF0000u);
    CHECK((DWORD)p_hints(h, 0x1030) == 0xFF0000FFu);

    /* Setting stock IDI_APPLICATION must still fall back to the embedded .exe icon. */
    HICON app_ico = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)app_ico);
    CHECK(p_hints(h, 0x60) >= 3);
    CHECK((DWORD)p_hints(h, 0x1020) == 0xFFFF0000u);
    CHECK((DWORD)p_hints(h, 0x1030) == 0xFF0000FFu);

    /* Explicit custom WM_SETICON overrides the embedded .exe fallback. */
    HICON custom = make_solid_icon(24, 0xFFFF00FFu);
    CHECK(custom != NULL);
    SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)custom);
    CHECK((DWORD)p_hints(h, 0x1018) == 0xFFFF00FFu);
    CHECK(p_hints(h, 0x1030) == 0);

    /* Clearing custom WM_SETICON falls back cleanly to the embedded .exe icon again. */
    SendMessageW(h, WM_SETICON, ICON_BIG, 0);
    CHECK((DWORD)p_hints(h, 0x1020) == 0xFFFF0000u);
    CHECK((DWORD)p_hints(h, 0x1030) == 0xFF0000FFu);

    if (wayland_mode) {
        ShowWindow(h, SW_SHOW);
        MSG msg;
        DWORD end = GetTickCount() + 300;
        while ((int)(GetTickCount() - end) < 0) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(10);
        }
        CHECK(p_hints(h, 2) >= 3);
        CHECK(p_hints(h, 3) >= 1);
        CHECK((DWORD)p_hints(h, 0x110) == 0xFF00FF00u);
        CHECK((DWORD)p_hints(h, 0x120) == 0xFFFF0000u);
        CHECK((DWORD)p_hints(h, 0x130) == 0xFF0000FFu);
    }

    /* H17B-12: destroyed tt_wl_window guard in tt_wl_set_icon and tt_wl_set_owner. */
    CHECK(p_hints(NULL, 0x64) == 1);

    DestroyWindow(h);
    if (custom) DestroyIcon(custom);
}

int main(int argc, char **argv)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_hints = (wl_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    p_appid = (wl_appid_t)(void *)GetProcAddress(u32, "TitaniaWlTestAppId");
    CHECK(p_hints != NULL);
    CHECK(p_appid != NULL);

    char cmode[64] = "";
    if (GetEnvironmentVariableA("ANANICY_CHILD_MODE", cmode, sizeof cmode) > 0) {
        if (strcmp(cmode, "empty") == 0 || strcmp(cmode, "flag") == 0) {
            check_cmdline_comm("UPPER_GAME.exe", "UPPER_GAME.exe", NULL, NULL);
            check_app_id("UPPER_GAME.EXE");
            return fails ? 1 : 0;
        }
    }
    if (argc >= 2 && strcmp(argv[1], "child-upper") == 0) {
        check_cmdline_comm("UPPER_GAME.exe", "UPPER_GAME.exe", "child-upper", "hello_world");
        check_app_id("UPPER_GAME.EXE");
        return fails ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "child-space") == 0) {
        check_cmdline_comm("My Game.exe", "My Game.exe", "child-space", NULL);
        check_app_id("My_Game.exe");
        return fails ? 1 : 0;
    }
    if (argc >= 3 && strcmp(argv[1], "child-steam") == 0) {
        char want[64];
        snprintf(want, sizeof want, "steam_app_%s", argv[2]);
        check_app_id(want);
        return fails ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "child-steam-fallback") == 0) {
        check_app_id("test_ananicy_icon_1440.exe");
        return fails ? 1 : 0;
    }

    int wayland_mode = (argc >= 2 && strcmp(argv[1], "wayland") == 0);

    /* 1. Self /proc/self/cmdline + /proc/self/comm */
    check_cmdline_comm("test_ananicy_icon_1440.exe", "test_ananicy_ic",
                       argc >= 2 ? argv[1] : NULL, argc >= 3 ? argv[2] : NULL);

    /* 2. Default app_id (no SteamAppId/SteamGameId) */
    check_app_id("test_ananicy_icon_1440.exe");

    /* 3. Child processes for .EXE normalization, sanitized spaces, and SteamAppId/SteamGameId */
    char self_path[MAX_PATH];
    DWORD sl = GetModuleFileNameA(NULL, self_path, sizeof self_path);
    CHECK(sl > 0 && sl < sizeof self_path);
    if (sl > 0) {
        char tmpdir[MAX_PATH], sub[MAX_PATH], upper_exe[MAX_PATH], space_exe[MAX_PATH];
        CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0);
        snprintf(sub, sizeof sub, "%sananicy_1440_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(sub, NULL);
        snprintf(upper_exe, sizeof upper_exe, "%s\\UPPER_GAME.EXE", sub);
        snprintf(space_exe, sizeof space_exe, "%s\\My Game.exe", sub);
        CHECK(CopyFileA(self_path, upper_exe, FALSE));
        CHECK(CopyFileA(self_path, space_exe, FALSE));

        CHECK(run_child(upper_exe, "child-upper hello_world", NULL, NULL) == 0);
        {
            char empty_cmd[4] = "";
            char flag_cmd[32] = "-flag_only";
            CHECK(run_child_raw(upper_exe, empty_cmd, NULL, NULL, "empty") == 0);
            CHECK(run_child_raw(upper_exe, flag_cmd, NULL, NULL, "flag") == 0);
        }
        CHECK(run_child(space_exe, "child-space", NULL, NULL) == 0);
        CHECK(run_child(self_path, "child-steam 1145360", "1145360", NULL) == 0);
        CHECK(run_child(self_path, "child-steam 220", "0", "220") == 0);
        CHECK(run_child(self_path, "child-steam-fallback", "notanumber", "0") == 0);

        DeleteFileA(upper_exe);
        DeleteFileA(space_exe);
        RemoveDirectoryA(sub);
    }

    /* 4. PE embedded RT_GROUP_ICON fallback & H17B-12 */
    if (p_hints) test_pe_icon_fallback(wayland_mode);

    if (fails) {
        printf("TEST_ANANICY_ICON_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_ANANICY_ICON_1440 OK\n");
    return 0;
}
