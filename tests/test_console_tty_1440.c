/*
 * Regression tests for B35A-CONSOLE-TTY-OUTPUT + H7S-9:
 *  - PCN-3: Terminal resize (TIOCSWINSZ / SIGWINCH) updates GetConsoleScreenBufferInfo
 *  - PCN-4: Screen buffers > 65536 cells (e.g. 120x3000) persist and share across processes
 *  - PCN-5: CONOUT$ opened after an output-console call preserves VT colors/escapes without full-window redraws
 *  - PCN-6: ConPTY UTF-16 surrogate pair emoji -> single 4-byte UTF-8 (whole, split across writes, cell API)
 *  - PCN-9: VT CSI cursor moves, ED, EL, and SGR update GetConsoleScreenBufferInfo & ReadConsoleOutput
 *  - CON-3: FreeConsole + AttachConsole under a silent parent still delivers CONOUT$ and stdout to terminal
 *  - H7S-9: WinStationRegisterConsoleNotification prunes destroyed/dead HWNDs instead of leaking
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <conio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

typedef HRESULT (WINAPI *fn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, HPCON *);
typedef void (WINAPI *fn_ClosePseudoConsole)(HPCON);
typedef BOOLEAN (WINAPI *fn_WinStationRegisterConsoleNotification)(HANDLE, HWND, DWORD);
typedef BOOLEAN (WINAPI *fn_WinStationUnRegisterConsoleNotification)(HANDLE, HWND);

static void write_all(HANDLE h, const void *buf, DWORD len)
{
    const BYTE *p = (const BYTE *)buf;
    while (len) {
        DWORD w = 0;
        if (!WriteFile(h, p, len, &w, NULL) || !w) break;
        p += w;
        len -= w;
    }
}

static BOOL read_pipe_timeout(HANDLE h, void *buf, DWORD cap, DWORD *got_out, DWORD ms)
{
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, cap, NULL, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, ms) != WAIT_OBJECT_0) CancelIoEx(h, &ov);
        ok = GetOverlappedResult(h, &ov, &got, FALSE);
    } else if (ok) {
        ok = GetOverlappedResult(h, &ov, &got, FALSE);
    }
    CloseHandle(ov.hEvent);
    if (got_out) *got_out = got;
    return ok && got > 0;
}

/* --- PCN-4: large screen buffer (>65536 cells) persists & shares across processes --- */
static int pcn4_child(void)
{
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(out != INVALID_HANDLE_VALUE, "pcn4_child CONOUT$ open failed %lu", GetLastError());
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    memset(&csbi, 0, sizeof(csbi));
    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "pcn4_child CSBI failed %lu", GetLastError());
    CHECK(csbi.dwSize.X == 120 && csbi.dwSize.Y == 3000,
          "pcn4_child expected 120x3000 got %dx%d", csbi.dwSize.X, csbi.dwSize.Y);
    WCHAR rbuf[5] = {0};
    DWORD n = 0;
    COORD c1 = { 10, 2999 };
    CHECK(ReadConsoleOutputCharacterW(out, rbuf, 4, c1, &n) && n == 4 && memcmp(rbuf, L"END!", 8) == 0,
          "pcn4_child read (10,2999) n=%lu got=%04x %04x", (unsigned long)n, rbuf[0], rbuf[1]);
    COORD c2 = { 20, 2998 };
    CHECK(WriteConsoleOutputCharacterW(out, L"CHLD", 4, c2, &n) && n == 4,
          "pcn4_child write (20,2998) failed %lu", GetLastError());
    CloseHandle(out);
    return g_fail ? 1 : 0;
}

static void test_pcn4(void)
{
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(out != INVALID_HANDLE_VALUE, "PCN-4 CONOUT$ open failed %lu", GetLastError());
    if (out == INVALID_HANDLE_VALUE) return;

    COORD big = { 120, 3000 };
    CHECK(SetConsoleScreenBufferSize(out, big), "PCN-4 SetConsoleScreenBufferSize(120x3000) failed %lu", GetLastError());
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    memset(&csbi, 0, sizeof(csbi));
    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "PCN-4 CSBI after resize failed %lu", GetLastError());
    CHECK(csbi.dwSize.X == 120 && csbi.dwSize.Y == 3000,
          "PCN-4 expected 120x3000 got %dx%d", csbi.dwSize.X, csbi.dwSize.Y);

    DWORD n = 0;
    COORD c1 = { 10, 2999 };
    CHECK(WriteConsoleOutputCharacterW(out, L"END!", 4, c1, &n) && n == 4,
          "PCN-4 write row 2999 failed %lu", GetLastError());
    WCHAR rbuf[5] = {0};
    CHECK(ReadConsoleOutputCharacterW(out, rbuf, 4, c1, &n) && n == 4 && memcmp(rbuf, L"END!", 8) == 0,
          "PCN-4 read row 2999 n=%lu", (unsigned long)n);

    /* Cross-process visibility of grown shared console buffer */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" pcn4-child", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "PCN-4 CreateProcess child failed %lu", GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "PCN-4 child timed out");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "PCN-4 child exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    COORD c2 = { 20, 2998 };
    memset(rbuf, 0, sizeof(rbuf));
    CHECK(ReadConsoleOutputCharacterW(out, rbuf, 4, c2, &n) && n == 4 && memcmp(rbuf, L"CHLD", 8) == 0,
          "PCN-4 parent read child's (20,2998) n=%lu", (unsigned long)n);

    /* Invalid resize (< window) must fail without corrupting current 120x3000 size on both arches */
    COORD too_small = { 1, 1 };
    SetLastError(0);
    CHECK(!SetConsoleScreenBufferSize(out, too_small) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PCN-4 <window size should fail EINVAL, err=%lu", GetLastError());
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwSize.X == 120 && csbi.dwSize.Y == 3000,
          "PCN-4 size changed after failed <window resize: %dx%d", csbi.dwSize.X, csbi.dwSize.Y);

#ifndef _WIN64
    /* Artificial MAX_CONSOLE_CELLS cap removed in 287f9ba6e; on 32-bit, 32767x32767 overflows size_t -> ENOMEM */
    COORD huge = { 32767, 32767 };
    SetLastError(0);
    CHECK(!SetConsoleScreenBufferSize(out, huge) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "PCN-4 huge size should fail ENOMEM, err=%lu", GetLastError());
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwSize.X == 120 && csbi.dwSize.Y == 3000,
          "PCN-4 size changed after failed resize: %dx%d", csbi.dwSize.X, csbi.dwSize.Y);
#endif

    /* Shrink back to 80x25 cleanly */
    COORD small_sz = { 80, 25 };
    CHECK(SetConsoleScreenBufferSize(out, small_sz), "PCN-4 shrink back to 80x25 failed %lu", GetLastError());
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwSize.X == 80 && csbi.dwSize.Y == 25,
          "PCN-4 expected 80x25 after shrink got %dx%d", csbi.dwSize.X, csbi.dwSize.Y);

    CloseHandle(out);
}

/* --- PCN-6: ConPTY UTF-16 surrogate pairs -> valid 4-byte UTF-8 --- */
static int pcn6_child(void)
{
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(out != INVALID_HANDLE_VALUE, "pcn6_child CONOUT$ failed %lu", GetLastError());
    DWORD n = 0;
    /* 1. Single WriteConsoleW with surrogate pair U+1F600 */
    static const WCHAR whole[] = { L'[', L'1', L':', 0xD83D, 0xDE00, L']' };
    CHECK(WriteConsoleW(out, whole, 6, &n, NULL) && n == 6, "pcn6 whole write failed");

    /* 2. Surrogate pair split across two WriteConsoleW calls */
    static const WCHAR part1[] = { L'[', L'2', L':', 0xD83D };
    static const WCHAR part2[] = { 0xDE00, L']' };
    CHECK(WriteConsoleW(out, part1, 4, &n, NULL) && n == 4, "pcn6 part1 failed");
    CHECK(WriteConsoleW(out, part2, 2, &n, NULL) && n == 2, "pcn6 part2 failed");

    /* 3. Lone high surrogate followed by ASCII 'Z' */
    static const WCHAR lone1[] = { L'[', L'3', L':', 0xD83D };
    static const WCHAR lone2[] = { L'Z', L']' };
    CHECK(WriteConsoleW(out, lone1, 4, &n, NULL) && n == 4, "pcn6 lone1 failed");
    CHECK(WriteConsoleW(out, lone2, 2, &n, NULL) && n == 2, "pcn6 lone2 failed");

    /* 4. Cell API (pcon_emit_cells path) with surrogate pair U+1F680 (rocket) */
    static const WCHAR rocket[] = { L'[', L'4', L':', 0xD83D, 0xDE80, L']' };
    COORD pos = { 0, 2 };
    CHECK(WriteConsoleOutputCharacterW(out, rocket, 6, pos, &n) && n == 6, "pcn6 cell write failed");

    CloseHandle(out);
    return g_fail ? 1 : 0;
}

static const void *mem_find(const void *hay, size_t hlen, const void *needle, size_t nlen)
{
    if (!nlen || hlen < nlen) return NULL;
    const BYTE *h = (const BYTE *)hay;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(h + i, needle, nlen) == 0) return h + i;
    }
    return NULL;
}

static void test_pcn6(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CreatePseudoConsole pCPC = (fn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole");
    fn_ClosePseudoConsole pClPC = (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(pCPC && pClPC, "PCN-6 CreatePseudoConsole missing");
    if (!pCPC || !pClPC) return;

    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_pcn6_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 8192, 8192, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "PCN-6 CreateNamedPipe failed %lu", GetLastError());
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "PCN-6 client pipe failed %lu", GetLastError());

    HPCON hpc = NULL;
    COORD sz = { 40, 10 };
    HRESULT hr = pCPC(sz, cli, cli, 0, &hpc);
    CHECK(hr == S_OK && hpc != NULL, "PCN-6 CreatePseudoConsole hr=0x%lx", (unsigned long)hr);
    CloseHandle(cli);
    if (hr != S_OK || !hpc) { CloseHandle(srv); return; }

    SIZE_T attr_sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
    LPPROC_THREAD_ATTRIBUTE_LIST alist = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_sz);
    CHECK(alist && InitializeProcThreadAttributeList(alist, 1, 0, &attr_sz), "PCN-6 init attr list");
    CHECK(UpdateProcThreadAttribute(alist, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc, sizeof(hpc), NULL, NULL),
          "PCN-6 update attr list");

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = alist;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" pcn6-child", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi),
          "PCN-6 CreateProcess failed %lu", GetLastError());

    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "PCN-6 child timed out");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "PCN-6 child exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    pClPC(hpc);

    BYTE out[4096];
    size_t total = 0;
    while (total < sizeof(out)) {
        DWORD got = 0;
        if (!read_pipe_timeout(srv, out + total, (DWORD)(sizeof(out) - total), &got, 500)) break;
        total += got;
    }
    CloseHandle(srv);
    DeleteProcThreadAttributeList(alist);
    free(alist);

    static const BYTE want1[] = { '[', '1', ':', 0xF0, 0x9F, 0x98, 0x80, ']' };
    static const BYTE want2[] = { '[', '2', ':', 0xF0, 0x9F, 0x98, 0x80, ']' };
    static const BYTE want3_tail[] = { 'Z', ']' };
    static const BYTE want4[] = { '[', '4', ':', 0xF0, 0x9F, 0x9A, 0x80, ']' };
    static const BYTE bad_wtf8[] = { 0xED, 0xA0, 0xBD };

    CHECK(mem_find(out, total, want1, sizeof(want1)) != NULL, "PCN-6 missing valid UTF-8 [1:U+1F600] (total=%u)", (unsigned)total);
    CHECK(mem_find(out, total, want2, sizeof(want2)) != NULL, "PCN-6 missing split-write UTF-8 [2:U+1F600]");
    const BYTE *p3 = (const BYTE *)mem_find(out, total, "[3:", 3);
    CHECK(p3 != NULL && mem_find(p3, total - (size_t)(p3 - out), want3_tail, sizeof(want3_tail)) != NULL,
          "PCN-6 lone high surrogate broke trailing 'Z]'");
    CHECK(mem_find(out, total, want4, sizeof(want4)) != NULL, "PCN-6 missing cell-API UTF-8 [4:U+1F680]");
    CHECK(mem_find(out, total, bad_wtf8, sizeof(bad_wtf8)) == NULL, "PCN-6 emitted invalid WTF-8 surrogate ED A0 BD!");
}

/* --- PCN-9: VT escape sequences update CSBI and ReadConsoleOutput --- */
static void test_pcn9(void)
{
    HANDLE out = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(out != INVALID_HANDLE_VALUE, "PCN-9 CreateConsoleScreenBuffer failed %lu", GetLastError());
    if (out == INVALID_HANDLE_VALUE) return;

    CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING),
          "PCN-9 SetConsoleMode failed %lu", GetLastError());
    DWORD n = 0;
    CONSOLE_SCREEN_BUFFER_INFO csbi;

    const WCHAR *init = L"HELLO WORLD\r\nSECOND LINE";
    CHECK(WriteConsoleW(out, init, (DWORD)wcslen(init), &n, NULL), "PCN-9 init write");

    /* CUP: ESC[1;7H -> (6, 0), then EL 0: ESC[K -> erases "WORLD" */
    const WCHAR *s1 = L"\x1b[1;7H\x1b[K";
    CHECK(WriteConsoleW(out, s1, (DWORD)wcslen(s1), &n, NULL), "PCN-9 CUP+EL");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "PCN-9 CSBI 1");
    CHECK(csbi.dwCursorPosition.X == 6 && csbi.dwCursorPosition.Y == 0,
          "PCN-9 CUP expected (6,0) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);
    WCHAR row0[12] = {0};
    COORD z = { 0, 0 };
    CHECK(ReadConsoleOutputCharacterW(out, row0, 11, z, &n) && n == 11 && memcmp(row0, L"HELLO      ", 22) == 0,
          "PCN-9 EL 0 failed: got '%.11ls'", row0);

    /* CUP ESC[10;5H -> (4, 9); then CUU 2, CUF 3, CUD 1, CUB 1 -> (6, 8) */
    const WCHAR *s2 = L"\x1b[10;5H";
    CHECK(WriteConsoleW(out, s2, (DWORD)wcslen(s2), &n, NULL), "PCN-9 CUP 10;5");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 4 && csbi.dwCursorPosition.Y == 9,
          "PCN-9 expected (4,9) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);

    const WCHAR *s3 = L"\x1b[2A\x1b[3C\x1b[1B\x1b[1D";
    CHECK(WriteConsoleW(out, s3, (DWORD)wcslen(s3), &n, NULL), "PCN-9 relative moves");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 6 && csbi.dwCursorPosition.Y == 8,
          "PCN-9 rel moves expected (6,8) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);

    /* SGR: ESC[31;44m -> fg red (4) + bg blue (0x10) = 0x14; write 'X' */
    const WCHAR *s4 = L"\x1b[31;44mX";
    CHECK(WriteConsoleW(out, s4, (DWORD)wcslen(s4), &n, NULL), "PCN-9 SGR 31;44");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.wAttributes == 0x14,
          "PCN-9 SGR 31;44 expected attr 0x14 got 0x%x", csbi.wAttributes);

    CHAR_INFO ci;
    COORD bsz = { 1, 1 }, bpos = { 0, 0 };
    SMALL_RECT sr = { 6, 8, 6, 8 };
    CHECK(ReadConsoleOutputW(out, &ci, bsz, bpos, &sr) && ci.Char.UnicodeChar == L'X' && ci.Attributes == 0x14,
          "PCN-9 cell (6,8) expected 'X'/0x14 got %04x/0x%x", ci.Char.UnicodeChar, ci.Attributes);

    /* SGR bold + green -> 0x1A, then extended RGB shouldn't flip reverse/underline, then reset -> 0x07 */
    const WCHAR *s5 = L"\x1b[1;32mY\x1b[38;2;255;7;4mZ";
    CHECK(WriteConsoleW(out, s5, (DWORD)wcslen(s5), &n, NULL), "PCN-9 SGR bold+rgb");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && (csbi.wAttributes & 0xC000) == 0 && (csbi.wAttributes & 0xFF) == 0x1A,
          "PCN-9 SGR bold+rgb attr=0x%x", csbi.wAttributes);
    sr.Left = sr.Right = 7; sr.Top = sr.Bottom = 8;
    CHECK(ReadConsoleOutputW(out, &ci, bsz, bpos, &sr) && ci.Char.UnicodeChar == L'Y' && ci.Attributes == 0x1A,
          "PCN-9 cell (7,8) expected 'Y'/0x1A got %04x/0x%x", ci.Char.UnicodeChar, ci.Attributes);

    /* Reset SGR + ED 2 + Home */
    const WCHAR *s6 = L"\x1b[0m\x1b[2J\x1b[H";
    CHECK(WriteConsoleW(out, s6, (DWORD)wcslen(s6), &n, NULL), "PCN-9 reset+ED2+H");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.wAttributes == 0x07 &&
          csbi.dwCursorPosition.X == 0 && csbi.dwCursorPosition.Y == 0,
          "PCN-9 after reset+ED2+H attr=0x%x pos=(%d,%d)", csbi.wAttributes,
          csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);
    sr.Left = sr.Right = 6; sr.Top = sr.Bottom = 8;
    CHECK(ReadConsoleOutputW(out, &ci, bsz, bpos, &sr) && ci.Char.UnicodeChar == L' ' && ci.Attributes == 0x07,
          "PCN-9 ED 2 did not clear (6,8): ch=%04x attr=0x%x", ci.Char.UnicodeChar, ci.Attributes);

    /* Private CSI sequence (ESC[?25l) must NOT alter cursor or attr */
    const WCHAR *s7 = L"\x1b[5;5H\x1b[?25l";
    CHECK(WriteConsoleW(out, s7, (DWORD)wcslen(s7), &n, NULL), "PCN-9 private CSI");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 4 && csbi.dwCursorPosition.Y == 4,
          "PCN-9 private CSI altered cursor to (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);

    CloseHandle(out);
}

/* --- H7S-9: WinStationRegisterConsoleNotification dead-HWND leak --- */
static size_t read_rss_kb(void)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\statm", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    char buf[128] = {0};
    DWORD n = 0;
    ReadFile(f, buf, sizeof(buf) - 1, &n, NULL);
    CloseHandle(f);
    unsigned long pages = 0, rss = 0;
    sscanf(buf, "%lu %lu", &pages, &rss);
    return (size_t)rss * 4u;
}

static void test_h7s9(void)
{
    HMODULE mw = LoadLibraryA("winsta.dll");
    CHECK(mw != NULL, "H7S-9 LoadLibrary(winsta) failed %lu", GetLastError());
    if (!mw) return;
    fn_WinStationRegisterConsoleNotification pReg =
        (fn_WinStationRegisterConsoleNotification)GetProcAddress(mw, "WinStationRegisterConsoleNotification");
    fn_WinStationUnRegisterConsoleNotification pUnreg =
        (fn_WinStationUnRegisterConsoleNotification)GetProcAddress(mw, "WinStationUnRegisterConsoleNotification");
    CHECK(pReg && pUnreg, "H7S-9 WinStation*ConsoleNotification missing");
    if (!pReg || !pUnreg) return;

    /* Preserve existing API contract: NULL -> FALSE / ERROR_INVALID_WINDOW_HANDLE, synthetic non-NULL -> TRUE */
    SetLastError(0);
    CHECK(!pReg(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "H7S-9 NULL hwnd err=%lu", GetLastError());
    CHECK(pReg(NULL, (HWND)(uintptr_t)0x1234, 0) && pUnreg(NULL, (HWND)(uintptr_t)0x1234),
          "H7S-9 synthetic hwnd contract");

    /* Create/register/destroy real windows without unregistering */
    for (int i = 0; i < 64; i++) {
        HWND w = CreateWindowExA(0, "STATIC", "h7s9", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
        CHECK(w != NULL, "H7S-9 CreateWindowExA failed %lu", GetLastError());
        if (w) {
            CHECK(pReg(NULL, w, 0), "H7S-9 register real hwnd failed");
            DestroyWindow(w);
        }
    }

    /* Register 100,000 dead/non-window HWNDs without unregistering: on golden std::set leaks ~4.8 MiB */
    size_t rss_before = read_rss_kb();
    for (uintptr_t i = 1; i <= 100000; i++) {
        pReg(NULL, (HWND)(0x100000u + i * 4u), 0);
    }
    size_t rss_after = read_rss_kb();
    size_t delta_kb = rss_after > rss_before ? (rss_after - rss_before) : 0;
    CHECK(delta_kb < 1024, "H7S-9 g_console_notify_hwnds leaked %u KiB (before=%u after=%u)",
          (unsigned)delta_kb, (unsigned)rss_before, (unsigned)rss_after);
}

/* --- PTY modes driven by python3 harness --- */
static int pty_resize_mode(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    char msg[128], line[64];
    DWORD n = 0;
    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "PCN-3 initial CSBI failed");
    snprintf(msg, sizeof(msg), "INIT=%dx%d:%d,%d,%d,%d\n@READY1\n",
             csbi.dwSize.X, csbi.dwSize.Y,
             csbi.srWindow.Left, csbi.srWindow.Top, csbi.srWindow.Right, csbi.srWindow.Bottom);
    write_all(out, msg, (DWORD)strlen(msg));
    CHECK(ReadFile(in, line, sizeof(line), &n, NULL) && n > 0, "PCN-3 wait 1 failed");

    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "PCN-3 CSBI after resize 1 failed");
    snprintf(msg, sizeof(msg), "AFTER1=%dx%d:%d,%d,%d,%d\n@READY2\n",
             csbi.dwSize.X, csbi.dwSize.Y,
             csbi.srWindow.Left, csbi.srWindow.Top, csbi.srWindow.Right, csbi.srWindow.Bottom);
    write_all(out, msg, (DWORD)strlen(msg));
    CHECK(ReadFile(in, line, sizeof(line), &n, NULL) && n > 0, "PCN-3 wait 2 failed");

    CHECK(GetConsoleScreenBufferInfo(out, &csbi), "PCN-3 CSBI after resize 2 failed");
    snprintf(msg, sizeof(msg), "AFTER2=%dx%d:%d,%d,%d,%d\n",
             csbi.dwSize.X, csbi.dwSize.Y,
             csbi.srWindow.Left, csbi.srWindow.Top, csbi.srWindow.Right, csbi.srWindow.Bottom);
    write_all(out, msg, (DWORD)strlen(msg));
    return g_fail ? 1 : 0;
}

static int pty_pcn5_mode(void)
{
    /* Call GetConsoleScreenBufferInfo FIRST so primary_buf/active exists before opening CONOUT$ */
    HANDLE std_out = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    CHECK(GetConsoleScreenBufferInfo(std_out, &csbi), "PCN-5 initial CSBI failed");

    HANDLE conout = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(conout != INVALID_HANDLE_VALUE, "PCN-5 CONOUT$ failed %lu", GetLastError());
    CHECK(SetConsoleMode(conout, 0x7), "PCN-5 SetConsoleMode failed %lu", GetLastError());

    DWORD n = 0;
    const WCHAR *wred = L"\x1b[31mPCN5RED\x1b[0m\n";
    CHECK(WriteConsoleW(conout, wred, (DWORD)wcslen(wred), &n, NULL), "PCN-5 WriteConsoleW red failed");
    const char *agreen = "\x1b[32mPCN5GRN\x1b[0m\n";
    CHECK(WriteFile(conout, agreen, (DWORD)strlen(agreen), &n, NULL), "PCN-5 WriteFile green failed");

    const WCHAR *beg = L"@LINES_BEGIN\n";
    CHECK(WriteConsoleW(conout, beg, (DWORD)wcslen(beg), &n, NULL), "PCN-5 beg failed");
    for (int i = 0; i < 30; i++) {
        CHECK(WriteConsoleW(conout, L"abc\n", 4, &n, NULL), "PCN-5 line %d failed", i);
    }
    const WCHAR *end = L"@LINES_END\n";
    CHECK(WriteConsoleW(conout, end, (DWORD)wcslen(end), &n, NULL), "PCN-5 end failed");
    CloseHandle(conout);
    return g_fail ? 1 : 0;
}

static int pty_con3_silent_child(DWORD parent_pid)
{
    CHECK(FreeConsole(), "CON-3 child FreeConsole failed %lu", GetLastError());
    CHECK(AttachConsole(parent_pid), "CON-3 child AttachConsole(%lu) failed %lu",
          (unsigned long)parent_pid, GetLastError());
    DWORD n = 0;
    HANDLE std_out = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(WriteFile(std_out, "CON3_STD_OK\n", 12, &n, NULL), "CON-3 stdout WriteFile failed");
    HANDLE conout = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(conout != INVALID_HANDLE_VALUE, "CON-3 CONOUT$ open failed %lu", GetLastError());
    CHECK(WriteConsoleW(conout, L"CON3_CONOUT_OK\n", 15, &n, NULL), "CON-3 CONOUT$ WriteConsoleW failed");
    CloseHandle(conout);
    return g_fail ? 1 : 0;
}

static int pty_con3_silent_parent(void)
{
    /* Deliberately write NOTHING to stdout/console before spawning child! */
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" pty-con3-child %lu", self, (unsigned long)GetCurrentProcessId());
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CON-3 CreateProcess failed %lu", GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "CON-3 child timed out");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "CON-3 child exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return g_fail ? 1 : 0;
}

/* --- CO-3: shared console input queue across parent & child --- */
static int co3_child(const char *ev_ready_name, const char *ev_go_name)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "co3_child CONIN$ failed %lu", GetLastError());
    if (in == INVALID_HANDLE_VALUE) return 1;

    /* 1. Read records written by parent BEFORE child started */
    DWORD cnt = 0, got = 0;
    CHECK(GetNumberOfConsoleInputEvents(in, &cnt) && cnt == 2,
          "co3_child expected 2 parent events got %lu", (unsigned long)cnt);
    INPUT_RECORD pk[2], rd[2];
    memset(pk, 0, sizeof(pk));
    memset(rd, 0, sizeof(rd));
    CHECK(PeekConsoleInputW(in, pk, 2, &got) && got == 2 &&
          pk[0].EventType == KEY_EVENT && pk[0].Event.KeyEvent.uChar.UnicodeChar == L'Q' &&
          pk[0].Event.KeyEvent.bKeyDown == TRUE &&
          pk[1].EventType == KEY_EVENT && pk[1].Event.KeyEvent.bKeyDown == FALSE,
          "co3_child Peek mismatch got=%lu ch=%04x", (unsigned long)got, pk[0].Event.KeyEvent.uChar.UnicodeChar);
    CHECK(ReadConsoleInputW(in, rd, 2, &got) && got == 2 &&
          rd[0].Event.KeyEvent.uChar.UnicodeChar == L'Q',
          "co3_child Read mismatch got=%lu", (unsigned long)got);
    CHECK(GetNumberOfConsoleInputEvents(in, &cnt) && cnt == 0,
          "co3_child expected 0 after read got %lu", (unsigned long)cnt);

    /* 2. Signal parent we are waiting on CONIN$; parent writes 'Z' while we wait */
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_go = OpenEventA(SYNCHRONIZE, FALSE, ev_go_name);
    CHECK(ev_ready && ev_go, "co3_child OpenEvent failed %lu", GetLastError());
    if (ev_ready) SetEvent(ev_ready);
    CHECK(WaitForSingleObject(in, 3000) == WAIT_OBJECT_0, "co3_child WaitForSingleObject(CONIN$) timed out");
    if (ev_go) WaitForSingleObject(ev_go, 3000);
    memset(rd, 0, sizeof(rd));
    CHECK(ReadConsoleInputW(in, rd, 1, &got) && got == 1 &&
          rd[0].EventType == KEY_EVENT && rd[0].Event.KeyEvent.uChar.UnicodeChar == L'Z',
          "co3_child live Read mismatch got=%lu ch=%04x", (unsigned long)got, rd[0].Event.KeyEvent.uChar.UnicodeChar);

    /* 3. Write 'R' back for parent to read after we exit */
    INPUT_RECORD wr;
    memset(&wr, 0, sizeof(wr));
    wr.EventType = KEY_EVENT;
    wr.Event.KeyEvent.bKeyDown = TRUE;
    wr.Event.KeyEvent.wRepeatCount = 1;
    wr.Event.KeyEvent.wVirtualKeyCode = 'R';
    wr.Event.KeyEvent.uChar.UnicodeChar = L'R';
    DWORD written = 0;
    CHECK(WriteConsoleInputW(in, &wr, 1, &written) && written == 1, "co3_child WriteConsoleInput failed");

    if (ev_ready) CloseHandle(ev_ready);
    if (ev_go) CloseHandle(ev_go);
    CloseHandle(in);
    return g_fail ? 1 : 0;
}

static void test_co3(void)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "CO-3 CONIN$ open failed %lu", GetLastError());
    if (in == INVALID_HANDLE_VALUE) return;
    CHECK(FlushConsoleInputBuffer(in), "CO-3 FlushConsoleInputBuffer failed %lu", GetLastError());

    INPUT_RECORD recs[2];
    memset(recs, 0, sizeof(recs));
    recs[0].EventType = KEY_EVENT;
    recs[0].Event.KeyEvent.bKeyDown = TRUE;
    recs[0].Event.KeyEvent.wRepeatCount = 1;
    recs[0].Event.KeyEvent.wVirtualKeyCode = 'Q';
    recs[0].Event.KeyEvent.uChar.UnicodeChar = L'Q';
    recs[1] = recs[0];
    recs[1].Event.KeyEvent.bKeyDown = FALSE;
    DWORD wr = 0;
    CHECK(WriteConsoleInputW(in, recs, 2, &wr) && wr == 2, "CO-3 parent WriteConsoleInput failed %lu", GetLastError());

    char ev_ready_name[64], ev_go_name[64];
    snprintf(ev_ready_name, sizeof(ev_ready_name), "Local\\tt_co3_rdy_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(ev_go_name, sizeof(ev_go_name), "Local\\tt_co3_go_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, ev_go_name);

    char self[MAX_PATH], cmd[MAX_PATH + 192];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" co3-child %s %s", self, ev_ready_name, ev_go_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CO-3 CreateProcess failed %lu", GetLastError());

    if (pi.hProcess) {
        DWORD w = WaitForSingleObject(ev_ready, 3000);
        CHECK(w == WAIT_OBJECT_0, "CO-3 child did not reach wait stage (w=%lu)", (unsigned long)w);
        INPUT_RECORD zrec;
        memset(&zrec, 0, sizeof(zrec));
        zrec.EventType = KEY_EVENT;
        zrec.Event.KeyEvent.bKeyDown = TRUE;
        zrec.Event.KeyEvent.wRepeatCount = 1;
        zrec.Event.KeyEvent.wVirtualKeyCode = 'Z';
        zrec.Event.KeyEvent.uChar.UnicodeChar = L'Z';
        CHECK(WriteConsoleInputW(in, &zrec, 1, &wr) && wr == 1, "CO-3 parent live WriteConsoleInput failed");
        SetEvent(ev_go);

        DWORD cw = WaitForSingleObject(pi.hProcess, 4000);
        CHECK(cw == WAIT_OBJECT_0, "CO-3 child timed out");
        if (cw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "CO-3 child exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Parent must see only the 'R' written by child (not the 'Q'/'Z' consumed by child!) */
    DWORD cnt = 0, got = 0;
    CHECK(GetNumberOfConsoleInputEvents(in, &cnt) && cnt == 1,
          "CO-3 parent expected 1 event ('R') got %lu", (unsigned long)cnt);
    INPUT_RECORD out_rec;
    memset(&out_rec, 0, sizeof(out_rec));
    CHECK(ReadConsoleInputW(in, &out_rec, 1, &got) && got == 1 &&
          out_rec.EventType == KEY_EVENT && out_rec.Event.KeyEvent.uChar.UnicodeChar == L'R',
          "CO-3 parent read child 'R' failed got=%lu ch=%04x", (unsigned long)got, out_rec.Event.KeyEvent.uChar.UnicodeChar);

    CloseHandle(ev_ready);
    CloseHandle(ev_go);
    CloseHandle(in);
}

/* --- Review #1 regression: ConPTY FreeConsole must NOT wipe shared console input queue --- */
static int conpty_free_grandchild(const char *ev_ready_name, const char *ev_check_name)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_check = OpenEventA(SYNCHRONIZE, FALSE, ev_check_name);
    CHECK(in != INVALID_HANDLE_VALUE && ev_ready && ev_check, "conpty_free_grandchild open failed %lu", GetLastError());
    if (ev_ready) SetEvent(ev_ready);
    if (ev_check) WaitForSingleObject(ev_check, 4000);

    DWORD cnt = 0, n = 0;
    CHECK(GetNumberOfConsoleInputEvents(in, &cnt) && cnt == 1,
          "Review #1: ConPTY FreeConsole wiped shared queue (cnt=%lu, want 1)", (unsigned long)cnt);
    if (cnt == 1) {
        INPUT_RECORD rd;
        memset(&rd, 0, sizeof(rd));
        CHECK(ReadConsoleInputW(in, &rd, 1, &n) && n == 1 && rd.Event.KeyEvent.uChar.UnicodeChar == L'K',
              "Review #1: read 'K' mismatch ch=%04x", rd.Event.KeyEvent.uChar.UnicodeChar);
    }
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_check) CloseHandle(ev_check);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
    return g_fail ? 1 : 0;
}

static int conpty_free_child(void)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "conpty_free_child CONIN$ failed %lu", GetLastError());
    if (in == INVALID_HANDLE_VALUE) return 1;
    CHECK(FlushConsoleInputBuffer(in), "conpty_free_child flush failed");

    INPUT_RECORD wr;
    memset(&wr, 0, sizeof(wr));
    wr.EventType = KEY_EVENT;
    wr.Event.KeyEvent.bKeyDown = TRUE;
    wr.Event.KeyEvent.wRepeatCount = 1;
    wr.Event.KeyEvent.wVirtualKeyCode = 'K';
    wr.Event.KeyEvent.uChar.UnicodeChar = L'K';
    DWORD n = 0;
    CHECK(WriteConsoleInputW(in, &wr, 1, &n) && n == 1, "conpty_free_child write 'K' failed");
    CloseHandle(in);

    char ev_r[64], ev_c[64];
    snprintf(ev_r, sizeof(ev_r), "Local\\tt_pcon_r_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(ev_c, sizeof(ev_c), "Local\\tt_pcon_c_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
    HANDLE hc = CreateEventA(NULL, TRUE, FALSE, ev_c);

    char self[MAX_PATH], cmd[MAX_PATH + 192];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" conpty-free-grandchild %s %s", self, ev_r, ev_c);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "conpty_free_child spawn grandchild failed %lu", GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(hr, 4000) == WAIT_OBJECT_0, "grandchild did not start");
        /* This process IS the ConPTY child (tt_pcon_in_fd() >= 0): FreeConsole must NOT wipe shared shm->inq! */
        CHECK(FreeConsole(), "conpty_free_child FreeConsole failed %lu", GetLastError());
        SetEvent(hc);
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        CHECK(w == WAIT_OBJECT_0, "grandchild timed out");
        if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "grandchild exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hr);
    CloseHandle(hc);
    return g_fail ? 1 : 0;
}

static void test_conpty_freecon(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleA(kernel32.dll)");
    fn_CreatePseudoConsole pCPC = k32 ? (fn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole") : NULL;
    fn_ClosePseudoConsole pClPC = k32 ? (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole") : NULL;
    CHECK(pCPC != NULL && pClPC != NULL, "CreatePseudoConsole/ClosePseudoConsole exports");
    if (!pCPC || !pClPC) return;

    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_conpty_fc_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 8192, 8192, 0, NULL);
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "Review #1 pipe setup failed");
    HPCON hpc = NULL;
    COORD sz = { 40, 10 };
    HRESULT hr = pCPC(sz, cli, cli, 0, &hpc);
    CloseHandle(cli);
    CHECK(hr == S_OK && hpc != NULL, "Review #1 CreatePseudoConsole hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !hpc) { CloseHandle(srv); return; }

    SIZE_T attr_sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
    LPPROC_THREAD_ATTRIBUTE_LIST alist = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_sz);
    InitializeProcThreadAttributeList(alist, 1, 0, &attr_sz);
    UpdateProcThreadAttribute(alist, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc, sizeof(hpc), NULL, NULL);

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = alist;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    char self[MAX_PATH], cmd[MAX_PATH + 48];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" conpty-free-child", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi),
          "Review #1 CreateProcess failed %lu", GetLastError());
    if (pi.hProcess) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        CHECK(w == WAIT_OBJECT_0, "Review #1 child timed out");
        if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "Review #1 ConPTY FreeConsole child failed (exit=%lu)", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    pClPC(hpc);
    CloseHandle(srv);
    DeleteProcThreadAttributeList(alist);
    free(alist);
}

/* --- Review #3 regression: >8192 overflow into priv_queue + cross-process drain of shm->inq --- */
static int co3_drain_child(void)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "co3_drain_child CONIN$ failed");
    if (in == INVALID_HANDLE_VALUE) return 1;
    INPUT_RECORD buf[512];
    DWORD total = 0;
    for (;;) {
        DWORD cnt = 0, got = 0;
        if (!GetNumberOfConsoleInputEvents(in, &cnt) || cnt == 0) break;
        DWORD want = cnt < 512 ? cnt : 512;
        if (!ReadConsoleInputW(in, buf, want, &got) || !got) break;
        total += got;
    }
    CHECK(total == 8192, "co3_drain_child expected to drain 8192 shm records, got %lu", (unsigned long)total);
    CloseHandle(in);
    return g_fail ? 1 : 0;
}

static DWORD WINAPI overflow_read_thread(LPVOID arg)
{
    HANDLE in = (HANDLE)arg;
    static WCHAR wbuf[512];
    DWORD got = 0;
    if (!ReadConsoleW(in, wbuf, 512, &got, NULL)) return 10000;
    if (got != 309 || wbuf[0] != L'a' || wbuf[306] != L'a' || wbuf[307] != L'\r' || wbuf[308] != L'\n') return 20000 + got;
    return 0;
}

static void test_co3_overflow(void)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "Review #3 CONIN$ failed");
    if (in == INVALID_HANDLE_VALUE) return;
    CHECK(FlushConsoleInputBuffer(in), "Review #3 flush failed");
    CHECK(SetConsoleMode(in, ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT), "Review #3 SetConsoleMode failed");

    /* Push 8500 key-down records: 8192 enter shm->inq, 308 overflow into parent's priv_queue (last is '\r') */
    static INPUT_RECORD batch[500];
    for (int i = 0; i < 500; i++) {
        memset(&batch[i], 0, sizeof(batch[i]));
        batch[i].EventType = KEY_EVENT;
        batch[i].Event.KeyEvent.bKeyDown = TRUE;
        batch[i].Event.KeyEvent.wRepeatCount = 1;
        batch[i].Event.KeyEvent.wVirtualKeyCode = 'A';
        batch[i].Event.KeyEvent.uChar.UnicodeChar = L'a';
    }
    DWORD wr = 0;
    for (int b = 0; b < 16; b++) {
        CHECK(WriteConsoleInputW(in, batch, 500, &wr) && wr == 500, "Review #3 batch %d failed", b);
    }
    batch[499].Event.KeyEvent.wVirtualKeyCode = VK_RETURN;
    batch[499].Event.KeyEvent.uChar.UnicodeChar = L'\r';
    CHECK(WriteConsoleInputW(in, batch, 500, &wr) && wr == 500, "Review #3 final batch failed");

    /* Child drains all 8192 records from shm->inq, leaving shm->inq.count == 0 and parent priv_queue == 308 */
    char self[MAX_PATH], cmd[MAX_PATH + 48];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" co3-drain-child", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "Review #3 spawn failed");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "Review #3 drain child timed out");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "Review #3 drain child failed exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* _kbhit() must see the 308 records still in priv_queue */
    CHECK(_kbhit() != 0, "Review #3: _kbhit() missed records in priv_queue when shm->inq drained to 0");

    /* ReadConsoleW must drain priv_queue -> shm->inq and return all 309 WCHARs without livelocking */
    HANDLE thr = CreateThread(NULL, 0, overflow_read_thread, in, 0, NULL);
    CHECK(thr != NULL, "Review #3 CreateThread failed");
    if (thr) {
        DWORD w = WaitForSingleObject(thr, 1500);
        CHECK(w == WAIT_OBJECT_0, "Review #3: ReadConsoleW livelocked on priv_queue overflow after shm drain!");
        if (w == WAIT_OBJECT_0) {
            DWORD code = 99;
            GetExitCodeThread(thr, &code);
            CHECK(code == 0, "Review #3: ReadConsoleW returned wrong data (code=%lu)", (unsigned long)code);
        } else {
            CancelSynchronousIo(thr);
            WaitForSingleObject(thr, 500);
        }
        CloseHandle(thr);
    }
    CloseHandle(in);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "pcn4-child") == 0) return pcn4_child();
    if (argc >= 2 && strcmp(argv[1], "pcn6-child") == 0) return pcn6_child();
    if (argc >= 4 && strcmp(argv[1], "co3-child") == 0) return co3_child(argv[2], argv[3]);
    if (argc >= 2 && strcmp(argv[1], "conpty-free-child") == 0) return conpty_free_child();
    if (argc >= 4 && strcmp(argv[1], "conpty-free-grandchild") == 0) return conpty_free_grandchild(argv[2], argv[3]);
    if (argc >= 2 && strcmp(argv[1], "co3-drain-child") == 0) return co3_drain_child();
    if (argc >= 2 && strcmp(argv[1], "pty-resize") == 0) return pty_resize_mode();
    if (argc >= 2 && strcmp(argv[1], "pty-pcn5") == 0) return pty_pcn5_mode();
    if (argc >= 2 && strcmp(argv[1], "pty-con3") == 0) return pty_con3_silent_parent();
    if (argc >= 3 && strcmp(argv[1], "pty-con3-child") == 0) return pty_con3_silent_child((DWORD)strtoul(argv[2], NULL, 10));

    test_pcn4();
    test_pcn6();
    test_pcn9();
    test_h7s9();
    test_co3();
    test_conpty_freecon();
    test_co3_overflow();
    if (g_fail) {
        fprintf(stderr, "TEST_CONSOLE_TTY_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_CONSOLE_TTY_1440 CORE OK\n");
    return 0;
}
