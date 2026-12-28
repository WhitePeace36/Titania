/* Wave 1440 regression test:
 *  1. Async buffered logging (tt_log / OutputDebugStringA / __wine_dbg_output / __wine_dbg_write):
 *     - zero tt-log-writer thread spawned when silent
 *     - concurrent burst + >64 KiB oversized write + immediate ExitProcess flushes with zero lost lines
 *     - caller does not block when stderr pipe stalls beyond pipe buffer capacity
 *  2. Win11 26100 ClipCursor focus-loss parity (focus_event(w, false)):
 *     - process-wide focus loss clears ClipCursor (even with SetCursor(NULL)) so Alt-Tab back does not
 *       re-trap cursor/clicks, while same-process foreground switches and inactive ClipCursor (N4a) hold.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef int (__cdecl *wine_dbg_out_t)(const char *);
typedef int (WINAPI *wine_dbg_write_t)(const char *, unsigned int);
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef LONG (WINAPI *nt_display_string_t)(const USTR *);
typedef BOOL (WINAPI *wl_test_focus_t)(HWND, BOOL);
typedef BOOL (WINAPI *test_host_input_t)(HWND, int, int, int);

static nt_display_string_t p_nt_display_string;
static int use_ods_mode;

static void emit_tt_log_line(const char *ascii)
{
    if (use_ods_mode) {
        OutputDebugStringA(ascii);
        return;
    }
    if (!p_nt_display_string) return;
    WCHAR wbuf[128];
    int n = 0;
    while (ascii[n] && ascii[n] != '\n' && n < 127) { wbuf[n] = (WCHAR)(unsigned char)ascii[n]; n++; }
    wbuf[n] = 0;
    USTR us = { (USHORT)(n * sizeof(WCHAR)), (USHORT)((n + 1) * sizeof(WCHAR)), wbuf };
    p_nt_display_string(&us);
}

/* ---- Child worker modes ---- */
static DWORD WINAPI log_burst_worker(void *p)
{
    int id = (int)(INT_PTR)p;
    char msg[64];
    for (int j = 0; j < 50; j++) {
        snprintf(msg, sizeof msg, "ASYNC_LOG_T%d_%02d\n", id, j);
        emit_tt_log_line(msg);
    }
    return 0;
}

static int child_log_burst(int ods)
{
    use_ods_mode = ods;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    p_nt_display_string = nt ? (nt_display_string_t)(void *)GetProcAddress(nt, "NtDisplayString") : NULL;
    wine_dbg_out_t dbg_out = nt ? (wine_dbg_out_t)(void *)GetProcAddress(nt, "__wine_dbg_output") : NULL;
    wine_dbg_write_t dbg_wr = nt ? (wine_dbg_write_t)(void *)GetProcAddress(nt, "__wine_dbg_write") : NULL;

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, log_burst_worker, (void *)(INT_PTR)i, 0, NULL);
        if (!th[i]) return 90;
    }
    if (dbg_out) dbg_out("ASYNC_WINE_OUT_1440\n");
    if (dbg_wr) {
        const unsigned int big_sz = 80000;
        char *big = (char *)malloc(big_sz);
        if (!big) return 91;
        memset(big, 'A', big_sz);
        memcpy(big, "ASYNC_BIG_BEGIN_", 16);
        memcpy(big + big_sz - 15, "_ASYNC_BIG_END\n", 15);
        int w = dbg_wr(big, big_sz);
        free(big);
        if (w != (int)big_sz) return 92;
    }
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    emit_tt_log_line("ASYNC_LOG_FINAL_1440\n");
    ExitProcess(77);
}

static int child_log_pipe(const char *ev_arg)
{
    HANDLE ev = (HANDLE)(ULONG_PTR)strtoull(ev_arg, NULL, 10);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    wine_dbg_write_t dbg_wr = nt ? (wine_dbg_write_t)(void *)GetProcAddress(nt, "__wine_dbg_write") : NULL;
    if (!dbg_wr) return 93;
    const unsigned int sz = 512 * 1024;   /* >64 KiB Linux pipe AND >212 KiB socketpair */
    char *buf = (char *)malloc(sz);
    if (!buf) return 94;
    memset(buf, 'P', sz);
    memcpy(buf, "ASYNC_PIPE_START_", 17);
    memcpy(buf + sz - 16, "_ASYNC_PIPE_END\n", 16);
    int w = dbg_wr(buf, sz);
    free(buf);
    if (w != (int)sz) return 95;
    SetEvent(ev);   /* proves caller returned before parent started draining the pipe */
    ExitProcess(78);
}

/* ---- Parent subtests ---- */
static void test_silent_no_log_thread(void)
{
    char tmp[16];
    if (GetEnvironmentVariableA("TITANIA_DEBUG", tmp, sizeof tmp) > 0 ||
        GetEnvironmentVariableA("TITANIA_LOG", tmp, sizeof tmp) > 0)
        return;   /* skip check if harness enabled debug logging */
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    int found = 0;
    do {
        if (fd.cFileName[0] == '.') continue;
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"Z:\\proc\\self\\task\\%ls\\comm", fd.cFileName);
        FILE *f = _wfopen(p, L"r");
        if (f) {
            char name[32] = { 0 };
            if (fgets(name, sizeof name, f)) {
                if (strncmp(name, "tt-log-writer", 13) == 0) found = 1;
            }
            fclose(f);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    CHECK(!found);
}

static void test_async_log_burst_and_exit_flush(const char *self, int ods)
{
    char tdir[MAX_PATH], tfile[MAX_PATH], cmd[MAX_PATH + 64];
    CHECK(GetTempPathA(sizeof tdir, tdir) > 0);
    CHECK(GetTempFileNameA(tdir, "tlg", 0, tfile) != 0);

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hLog = CreateFileA(tfile, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hLog != INVALID_HANDLE_VALUE);

    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = hLog;
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, ods ? "log_burst_ods" : "log_burst");
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hLog);

    CHECK(ok);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 77);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    HANDLE fh = CreateFileA(tfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(fh, NULL);
        CHECK(sz > 80000);
        char *data = (char *)malloc(sz + 1);
        CHECK(data != NULL);
        if (data) {
            DWORD rd = 0;
            CHECK(ReadFile(fh, data, sz, &rd, NULL) && rd == sz);
            data[sz] = '\0';
            int missing = 0;
            for (int i = 0; i < 4; i++) {
                for (int j = 0; j < 50; j++) {
                    char needle[32];
                    snprintf(needle, sizeof needle, "ASYNC_LOG_T%d_%02d", i, j);
                    if (!strstr(data, needle)) missing++;
                }
            }
            CHECK(missing == 0);
            CHECK(strstr(data, "ASYNC_WINE_OUT_1440") != NULL);
            char *b1 = strstr(data, "ASYNC_BIG_BEGIN_");
            char *b2 = b1 ? strstr(b1, "_ASYNC_BIG_END") : NULL;
            CHECK(b1 != NULL && b2 != NULL && (size_t)(b2 - b1) == 80000 - 15);
            CHECK(strstr(data, "ASYNC_LOG_FINAL_1440") != NULL);
            free(data);
        }
        CloseHandle(fh);
    }
    DeleteFileA(tfile);
}

static void test_async_log_nonblocking_stalled_pipe(const char *self)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, &sa, 0));
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    HANDLE hDone = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(hDone != NULL);

    char prev_log[MAX_PATH] = { 0 }, prev_dbg[32] = { 0 };
    DWORD had_log = GetEnvironmentVariableA("TITANIA_LOG", prev_log, sizeof prev_log);
    DWORD had_dbg = GetEnvironmentVariableA("TITANIA_DEBUG", prev_dbg, sizeof prev_dbg);
    SetEnvironmentVariableA("TITANIA_LOG", NULL);
    SetEnvironmentVariableA("TITANIA_DEBUG", NULL);

    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = hWrite;
    PROCESS_INFORMATION pi = { 0 };
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" log_pipe %llu", self, (unsigned long long)(ULONG_PTR)hDone);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);

    SetEnvironmentVariableA("TITANIA_LOG", had_log ? prev_log : NULL);
    SetEnvironmentVariableA("TITANIA_DEBUG", had_dbg ? prev_dbg : NULL);
    CloseHandle(hWrite);

    CHECK(ok);
    if (ok) {
        /* Child must finish queuing 512 KiB and signal hDone BEFORE parent drains a single byte! */
        DWORD w = WaitForSingleObject(hDone, 2500);
        CHECK(w == WAIT_OBJECT_0);

        size_t cap = 600 * 1024, total = 0;
        char *acc = (char *)malloc(cap);
        CHECK(acc != NULL);
        if (acc) {
            char chunk[16384];
            DWORD got = 0;
            while (ReadFile(hRead, chunk, sizeof chunk, &got, NULL) && got > 0) {
                if (total + got + 1 > cap) {
                    cap = (total + got + 1) * 2;
                    char *nb = (char *)realloc(acc, cap);
                    if (!nb) break;
                    acc = nb;
                }
                memcpy(acc + total, chunk, got);
                total += got;
            }
            acc[total] = '\0';
            CHECK(total >= 512 * 1024);
            char *p1 = strstr(acc, "ASYNC_PIPE_START_");
            char *p2 = p1 ? strstr(p1, "_ASYNC_PIPE_END") : NULL;
            CHECK(p1 != NULL && p2 != NULL && (size_t)(p2 - p1) == 512 * 1024 - 16);
            free(acc);
        }

        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 78);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(hRead);
    CloseHandle(hDone);
}

/* ---- ClipCursor focus-loss parity subtest ---- */
static BOOL keep_cursor;
static int ldown_cnt, lup_cnt;
static POINT ldown_pt, lup_pt;

static LRESULT CALLBACK clip_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETCURSOR && keep_cursor) return TRUE;
    if (m == WM_LBUTTONDOWN) { ldown_cnt++; ldown_pt.x = (short)LOWORD(lp); ldown_pt.y = (short)HIWORD(lp); }
    if (m == WM_LBUTTONUP) { lup_cnt++; lup_pt.x = (short)LOWORD(lp); lup_pt.y = (short)HIWORD(lp); }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(1);
    } while ((LONG)(end - GetTickCount()) > 0);
}

static void test_clip_cursor_focus_loss(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    wl_test_focus_t wl_focus = u32 ? (wl_test_focus_t)(void *)GetProcAddress(u32, "TitaniaWlTestFocus") : NULL;
    test_host_input_t host_in = u32 ? (test_host_input_t)(void *)GetProcAddress(u32, "TitaniaTestHostInput") : NULL;
    CHECK(wl_focus != NULL && host_in != NULL);
    if (!wl_focus || !host_in) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = clip_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"AsyncLogClip1440";
    RegisterClassW(&wc);

    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND w = CreateWindowExW(0, wc.lpszClassName, L"main", WS_POPUP | WS_VISIBLE, 40, 40, 320, 240, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"peer", WS_POPUP | WS_VISIBLE, 400, 40, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL && w2 != NULL);
    pump_ms(50);

    SetForegroundWindow(w);
    CHECK(wl_focus(w, TRUE));
    pump_ms(50);

    /* Hide cursor + apply small clip in upper-left of w */
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    keep_cursor = TRUE;
    SetCursor(NULL);
    RECT small_clip = { 60, 60, 100, 100 }, got = { 0 };
    CHECK(ClipCursor(&small_clip));
    CHECK(GetClipCursor(&got) && EqualRect(&got, &small_clip));

    /* Same-process foreground switch must PRESERVE ClipCursor */
    SetForegroundWindow(w2);
    pump_ms(30);
    CHECK(GetClipCursor(&got) && EqualRect(&got, &small_clip));
    SetForegroundWindow(w);
    pump_ms(30);
    CHECK(GetClipCursor(&got) && EqualRect(&got, &small_clip));

    /* Wayland Alt-Tab focus loss (focus_event(w, false)) MUST reset ClipCursor to full screen */
    CHECK(wl_focus(w, FALSE));
    pump_ms(50);
    CHECK(GetClipCursor(&got) && (got.right - got.left) >= sw && (got.bottom - got.top) >= sh);

    /* Alt-Tab back: ClipCursor must stay cleared (no stale re-lock / clamping) and clicks must reach w */
    CHECK(wl_focus(w, TRUE));
    pump_ms(50);
    CHECK(GetClipCursor(&got) && (got.right - got.left) >= sw && (got.bottom - got.top) >= sh);

    ldown_cnt = lup_cnt = 0;
    CHECK(host_in(w, 4, 1, 0));       /* pointer enter w */
    CHECK(host_in(w, 1, 200, 160));   /* motion to client (200, 160) -> screen (240, 200), outside small_clip */
    pump_ms(50);
    POINT pt = { 0, 0 };
    CHECK(GetCursorPos(&pt) && pt.x == 240 && pt.y == 200);
    CHECK(host_in(w, 3, 0x110 /* BTN_LEFT */, 1));
    CHECK(host_in(w, 3, 0x110 /* BTN_LEFT */, 0));
    pump_ms(50);
    CHECK(ldown_cnt == 1 && ldown_pt.x == 200 && ldown_pt.y == 160);
    CHECK(lup_cnt == 1 && lup_pt.x == 200 && lup_pt.y == 160);

    /* N4a: ClipCursor called while inactive must still be preserved when focus returns */
    CHECK(wl_focus(w, FALSE));
    pump_ms(30);
    CHECK(ClipCursor(&small_clip));
    CHECK(wl_focus(w, TRUE));
    pump_ms(50);
    CHECK(GetClipCursor(&got) && EqualRect(&got, &small_clip));

    ClipCursor(NULL);
    keep_cursor = FALSE;
    SetCursor(arrow);
    DestroyWindow(w2);
    DestroyWindow(w);
    pump_ms(30);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "log_burst") == 0) return child_log_burst(0);
    if (argc >= 2 && strcmp(argv[1], "log_burst_ods") == 0) return child_log_burst(1);
    if (argc >= 3 && strcmp(argv[1], "log_pipe") == 0) return child_log_pipe(argv[2]);

    char self[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0);
    if (argc >= 2 && strcmp(argv[1], "ods") == 0) {
        test_async_log_burst_and_exit_flush(self, 1);
    } else {
        test_silent_no_log_thread();
        test_async_log_burst_and_exit_flush(self, 0);
        test_async_log_nonblocking_stalled_pipe(self);
        test_clip_cursor_focus_loss();
    }

    printf(fails ? "TEST_ASYNC_LOG_CLIP_1440: %d failed\n" : "TEST_ASYNC_LOG_CLIP_1440 OK\n", fails);
    return fails != 0;
}
