/* Console input events (src/console_input.cpp). Without a terminal: the failure cases. "tty" (run under
 * script(1), which types "aB<Up><F5><Enter>" into the pseudo-terminal): key events from terminal bytes,
 * WriteConsoleInput, Peek/Read/Flush and ReadConsoleW on injected keys. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static INPUT_RECORD key(WORD vk, WCHAR ch, BOOL down)
{
    INPUT_RECORD r; memset(&r, 0, sizeof r);
    r.EventType = KEY_EVENT;
    r.Event.KeyEvent.bKeyDown = down; r.Event.KeyEvent.wRepeatCount = 1; r.Event.KeyEvent.wVirtualKeyCode = vk; r.Event.KeyEvent.uChar.UnicodeChar = ch;
    return r;
}

/* ---- screen buffers (console_output.cpp) ---- */
static int cells_are(HANDLE b, short x, short y, const WCHAR *want)
{
    WCHAR got[128] = { 0 }; DWORD n = 0; COORD c = { x, y };
    DWORD len = (DWORD)wcslen(want);
    return ReadConsoleOutputCharacterW(b, got, len, c, &n) && n == len && !memcmp(got, want, len * 2);
}
/* the call raises an access violation */
static jmp_buf av_jmp;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(av_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#define CHECK_RAISES(call) do { \
    void *veh = AddVectoredExceptionHandler(1, on_av); \
    if (!setjmp(av_jmp)) { BOOL ok = (call); printf("FAIL line %d: %s = %d (error %lu), no exception\n", __LINE__, #call, ok, GetLastError()); fails++; } \
    RemoveVectoredExceptionHandler(veh); } while (0)
static COORD at(short x, short y) { COORD c = { x, y }; return c; }
static void test_screen_buffer(void)
{
    SetLastError(0);   /* no graphics buffers; any other flags make a text buffer, 0 too (Windows 10.0.26100) */
    CHECK(CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, 2 /* CONSOLE_GRAPHICS_BUFFER */, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE b0 = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, 0, NULL);
    CHECK(b0 != INVALID_HANDLE_VALUE);
    if (b0 != INVALID_HANDLE_VALUE) CloseHandle(b0);
    HANDLE b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    CHECK(GetConsoleScreenBufferInfo(b, &info) && info.dwCursorPosition.X == 0 && info.dwCursorPosition.Y == 0 && info.wAttributes == 7);
    short W = info.dwSize.X, H = info.dwSize.Y;
    CHECK(W >= 20 && H >= 10 && info.srWindow.Right == W - 1 && info.srWindow.Bottom == H - 1);
    SetLastError(0);
    CHECK(!GetConsoleScreenBufferInfo((HANDLE)(ULONG_PTR)0xdead0, &info) && GetLastError() == ERROR_INVALID_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFOEX ex = { sizeof ex };
    CHECK(GetConsoleScreenBufferInfoEx(b, &ex) && ex.ColorTable[7] == 0xc0c0c0 && ex.dwSize.X == W);
    ex.cbSize = 10;
    SetLastError(0);
    CHECK(!GetConsoleScreenBufferInfoEx(b, &ex) && GetLastError() == ERROR_INVALID_PARAMETER);
    DWORD mode = 0;
    CHECK(GetConsoleMode(b, &mode) && (mode & ENABLE_PROCESSED_OUTPUT) && (mode & ENABLE_WRAP_AT_EOL_OUTPUT));

    /* WriteConsole: processed output, attributes, wrapping */
    DWORD n = 0;
    CHECK(WriteConsoleW(b, L"ab\r\ncd", 6, &n, NULL) && n == 6);
    CHECK(GetConsoleScreenBufferInfo(b, &info) && info.dwCursorPosition.X == 2 && info.dwCursorPosition.Y == 1);
    CHECK(cells_are(b, 0, 0, L"ab") && cells_are(b, 0, 1, L"cd"));
    CHECK(SetConsoleTextAttribute(b, 0x1E) && WriteConsoleA(b, "x", 1, &n, NULL) && n == 1);
    WORD attr = 0;
    CHECK(ReadConsoleOutputAttribute(b, &attr, 1, at(2, 1), &n) && n == 1 && attr == 0x1E);
    SetLastError(0);
    CHECK(!SetConsoleTextAttribute((HANDLE)(ULONG_PTR)0xdead0, 7) && GetLastError() == ERROR_INVALID_HANDLE);
    SetConsoleTextAttribute(b, 7);
    CHECK(SetConsoleCursorPosition(b, at(W - 2, 2)) && WriteConsoleW(b, L"WXYZ", 4, &n, NULL));
    CHECK(cells_are(b, W - 2, 2, L"WX") && cells_are(b, 0, 3, L"YZ"));
    CHECK(GetConsoleScreenBufferInfo(b, &info) && info.dwCursorPosition.X == 2 && info.dwCursorPosition.Y == 3);
    /* Win11 26100 conhost (kernel32:console:352): without ENABLE_WRAP_AT_EOL_OUTPUT, hitting the right margin
     * wraps X back to the start of the write run on the same row: "123" at W-2 -> '1'@(W-2), '2'@(W-1), '3'@(W-2) => "32". */
    CHECK(SetConsoleMode(b, ENABLE_PROCESSED_OUTPUT) && SetConsoleCursorPosition(b, at(W - 2, 4)) && WriteConsoleW(b, L"123", 3, &n, NULL));
    CHECK(cells_are(b, W - 2, 4, L"32") && GetConsoleScreenBufferInfo(b, &info) && info.dwCursorPosition.X == W - 1 && info.dwCursorPosition.Y == 4);
    SetConsoleMode(b, mode);
    CHECK(SetConsoleCursorPosition(b, at(0, 5)) && WriteConsoleW(b, L"\tz ab\bc", 7, &n, NULL) && cells_are(b, 8, 5, L"z ac"));
    /* a newline at the bottom scrolls */
    CHECK(SetConsoleCursorPosition(b, at(0, H - 1)) && WriteConsoleW(b, L"last\nnew", 8, &n, NULL));
    CHECK(cells_are(b, 0, H - 2, L"last") && cells_are(b, 0, H - 1, L"new") && cells_are(b, 0, 4, L"   "));
    /* WriteFile reaches the buffer too */
    CHECK(SetConsoleCursorPosition(b, at(0, 6)) && WriteFile(b, "file", 4, &n, NULL) && n == 4 && cells_are(b, 0, 6, L"file"));

    /* SetConsoleCursorPosition: inside the buffer only */
    SetLastError(0);
    CHECK(!SetConsoleCursorPosition(b, at(W, 0)) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!SetConsoleCursorPosition(b, at(0, -1)) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!SetConsoleCursorPosition(NULL, at(0, 0)) && GetLastError() == ERROR_INVALID_HANDLE);
    /* cursor info */
    CONSOLE_CURSOR_INFO ci = { 0 };
    CHECK(GetConsoleCursorInfo(b, &ci) && ci.dwSize == 25 && ci.bVisible);
    ci.dwSize = 50; ci.bVisible = FALSE;
    CHECK(SetConsoleCursorInfo(b, &ci) && GetConsoleCursorInfo(b, &ci) && ci.dwSize == 50 && !ci.bVisible);
    ci.dwSize = 0;
    SetLastError(0);
    CHECK(!SetConsoleCursorInfo(b, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
    ci.dwSize = 101;
    SetLastError(0);
    CHECK(!SetConsoleCursorInfo(b, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetConsoleCursorInfo(NULL, &ci) && GetLastError() == ERROR_INVALID_HANDLE);

    /* Fill: wraps over rows, stops at the end of the buffer */
    CHECK(FillConsoleOutputCharacterW(b, L'#', W + 5, at(0, 10), &n) && n == (DWORD)W + 5 && cells_are(b, W - 1, 10, L"#") && cells_are(b, 0, 11, L"#####"));
    CHECK(FillConsoleOutputCharacterA(b, '=', 10, at(W - 2, H - 1), &n) && n == 2 && cells_are(b, W - 2, H - 1, L"=="));
    CHECK(FillConsoleOutputAttribute(b, 0x47, 3, at(0, 11), &n) && n == 3 && ReadConsoleOutputAttribute(b, &attr, 1, at(2, 11), &n) && attr == 0x47);
    CHECK(FillConsoleOutputCharacterW(b, L'a', 0, at(0, 0), &n) && n == 0);
    /* Windows Server 2025 10.0.26100.34034, sweep119_win26100_{x64,x86}.tsv concount.FillConsoleOutputCharacterW.null: the
     * character is written, then the null count raises */
    CHECK_RAISES(FillConsoleOutputCharacterW(b, L'a', 1, at(0, 0), NULL));
    CHECK(cells_are(b, 0, 0, L"a"));
    n = 99; SetLastError(0);
    CHECK(!FillConsoleOutputCharacterW(INVALID_HANDLE_VALUE, L'a', 1, at(0, 0), &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0);
    /* WriteConsoleOutputCharacter / Attribute, ReadConsoleOutputCharacterA */
    CHECK(WriteConsoleOutputCharacterW(b, L"hello", 5, at(5, 12), &n) && n == 5 && cells_are(b, 5, 12, L"hello"));
    CHECK(WriteConsoleOutputCharacterA(b, "AB", 2, at(0, 12), &n) && n == 2 && cells_are(b, 0, 12, L"AB"));
    WORD attrs[2] = { 0x12, 0x34 }, back[2] = { 0 };
    CHECK(WriteConsoleOutputAttribute(b, attrs, 2, at(5, 12), &n) && n == 2 && ReadConsoleOutputAttribute(b, back, 2, at(5, 12), &n) && back[0] == 0x12 && back[1] == 0x34);
    char ca[6] = { 0 };
    CHECK(ReadConsoleOutputCharacterA(b, ca, 5, at(5, 12), &n) && n == 5 && !strcmp(ca, "hello"));
    CHECK_RAISES(WriteConsoleOutputCharacterW(b, L"x", 1, at(0, 0), NULL));   /* the same file, concount.WriteConsoleOutputCharacterW.null */
    CHECK(cells_are(b, 0, 0, L"x"));
    SetLastError(0);
    CHECK(!ReadConsoleOutputAttribute((HANDLE)(ULONG_PTR)0xdead0, back, 1, at(0, 0), &n) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(WriteConsoleOutputCharacterW(b, L"x", 1, at(W, 0), &n) && n == 0);   /* outside: nothing written */

    /* rectangles: WriteConsoleOutput / ReadConsoleOutput, clipped to the buffer */
    CHAR_INFO rect[6], out[6];
    for (int i = 0; i < 6; i++) { rect[i].Char.UnicodeChar = (WCHAR)('p' + i); rect[i].Attributes = (WORD)(0x10 + i); }
    SMALL_RECT r = { 10, 14, 12, 15 };
    CHECK(WriteConsoleOutputW(b, rect, at(3, 2), at(0, 0), &r) && r.Left == 10 && r.Right == 12 && r.Bottom == 15);
    CHECK(cells_are(b, 10, 14, L"pqr") && cells_are(b, 10, 15, L"stu"));
    memset(out, 0, sizeof out);
    r.Left = 10; r.Top = 14; r.Right = 12; r.Bottom = 15;
    CHECK(ReadConsoleOutputW(b, out, at(3, 2), at(0, 0), &r) && out[4].Char.UnicodeChar == 't' && out[4].Attributes == 0x14);
    SMALL_RECT edge = { (short)(W - 2), 14, (short)(W + 2), 14 };
    CHECK(WriteConsoleOutputW(b, rect, at(3, 2), at(0, 0), &edge) && edge.Right == W - 1 && cells_are(b, W - 2, 14, L"pq"));
    /* sweep125_win26100_{x64,x86}.tsv 7 (Windows Server 2025 10.0.26100.34034, conbuf.WriteConsoleOutputW.null.3x2) */
    CHECK_RAISES(WriteConsoleOutputW(b, NULL, at(3, 2), at(0, 0), &r));
    /* the same file, 7-42: a null, unreadable or (for a read) read-only buffer raises for every size, the region stays */
    SMALL_RECT cell = { 0, 0, 0, 0 };
    void *none = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS), *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(none && ro);
    static const COORD sizes[] = { { 3, 2 }, { 2, 2 }, { 1, 1 } };
    for (int i = 0; i < 3; i++) for (int k = 0; k < 3; k++) {
        CHAR_INFO *buf = k == 0 ? NULL : k == 1 ? none : ro;
        SMALL_RECT to = { 0, 0, (short)(sizes[i].X - 1), (short)(sizes[i].Y - 1) }, was = to;
        CHECK_RAISES(ReadConsoleOutputW(b, buf, sizes[i], at(0, 0), &to));
        CHECK_RAISES(ReadConsoleOutputA(b, buf, sizes[i], at(0, 0), &to));
        if (k < 2) {
            CHECK_RAISES(WriteConsoleOutputW(b, buf, sizes[i], at(0, 0), &to));
            CHECK_RAISES(WriteConsoleOutputA(b, buf, sizes[i], at(0, 0), &to));
        } else {
            CHECK(WriteConsoleOutputW(b, buf, sizes[i], at(0, 0), &to));
            CHECK(WriteConsoleOutputA(b, buf, sizes[i], at(0, 0), &to));
        }
        CHECK(!memcmp(&to, &was, sizeof to));
    }
    /* 43-69: the character and attribute reads fail instead; nothing asked for is fine */
    for (int k = 0; k < 3; k++) for (int f = 0; f < 3; f++) for (DWORD len = 0; len <= 4; len += len ? 3 : 1) {
        void *buf = k == 0 ? NULL : k == 1 ? none : ro;
        n = 0x5555; SetLastError(0xDEAD);
        BOOL ok = f == 0 ? ReadConsoleOutputCharacterW(b, buf, len, at(0, 0), &n) : f == 1 ? ReadConsoleOutputCharacterA(b, buf, len, at(0, 0), &n)
                : ReadConsoleOutputAttribute(b, buf, len, at(0, 0), &n);
        DWORD e = GetLastError();
        if (ok != !len || e != (len ? ERROR_NOACCESS : 0xDEAD) || n) { printf("FAIL line %d: read %d, buffer %d, %lu cells = %d, error %lu, count %lu\n", __LINE__, f, k, len, ok, e, n); fails++; }
    }
    VirtualFree(none, 0, MEM_RELEASE); VirtualFree(ro, 0, MEM_RELEASE);
    /* 0x0 cells: sweep118_win26100_{x64,x86}.tsv 285, 289, 293 (console.*.null.count_0) */
    SetLastError(0);
    CHECK(!WriteConsoleOutputW(b, NULL, at(0, 0), at(0, 0), &cell) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!WriteConsoleOutputA(b, NULL, at(0, 0), at(0, 0), &cell) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!cell.Left && !cell.Top && !cell.Right && !cell.Bottom);
    SetLastError(0);
    CHECK(!ReadConsoleOutputW(b, NULL, at(0, 0), at(0, 0), &cell) && GetLastError() == ERROR_INVALID_FUNCTION);
    CHECK(!cell.Left && !cell.Top && cell.Right == -1 && cell.Bottom == -1);
    /* no text: sweep118 304, 305, 308, 309, 312, 313; WriteConsoleW leaves the count alone when it fails */
    n = 0x5555; SetLastError(0);
    CHECK(!WriteConsoleW(b, NULL, 1, &n, NULL) && GetLastError() == ERROR_NOACCESS && n == 0x5555);
    CHECK(WriteConsoleW(b, NULL, 0, &n, NULL) && n == 0);
    n = 0x5555; SetLastError(0);
    CHECK(!WriteConsoleOutputCharacterW(b, NULL, 1, at(0, 0), &n) && GetLastError() == ERROR_NOACCESS && n == 0);
    n = 0x5555;
    CHECK(WriteConsoleOutputCharacterW(b, NULL, 0, at(0, 0), &n) && n == 0);
    n = 0x5555; SetLastError(0);
    CHECK(!WriteConsoleOutputAttribute(b, NULL, 1, at(0, 0), &n) && GetLastError() == ERROR_NOACCESS && n == 0);
    n = 0x5555;
    CHECK(WriteConsoleOutputAttribute(b, NULL, 0, at(0, 0), &n) && n == 0);
    CHAR_INFO ra[1] = { { { 'Q' }, 7 } };
    SMALL_RECT one = { 0, 13, 0, 13 };
    CHECK(WriteConsoleOutputA(b, ra, at(1, 1), at(0, 0), &one) && cells_are(b, 0, 13, L"Q"));

    /* ScrollConsoleScreenBuffer */
    WriteConsoleOutputCharacterW(b, L"ABC", 3, at(0, 16), &n);
    SMALL_RECT src = { 0, 16, 2, 16 };
    CHAR_INFO fill; fill.Char.UnicodeChar = '.'; fill.Attributes = 7;
    CHECK(ScrollConsoleScreenBufferW(b, &src, NULL, at(0, 17), &fill) && cells_are(b, 0, 17, L"ABC") && cells_are(b, 0, 16, L"..."));
    SMALL_RECT clip = { 0, 16, (short)(W - 1), 16 };   /* the destination outside the clip: only the source is cleared */
    WriteConsoleOutputCharacterW(b, L"DEF", 3, at(0, 16), &n);
    fill.Char.UnicodeChar = '-';
    CHECK(ScrollConsoleScreenBufferW(b, &src, &clip, at(0, 17), &fill) && cells_are(b, 0, 16, L"---") && cells_are(b, 0, 17, L"ABC"));
    /* sweep125_win26100_{x64,x86}.tsv conbuf.ScrollConsoleScreenBufferW.fill.null */
    CHECK_RAISES(ScrollConsoleScreenBufferW(b, &src, NULL, at(0, 17), NULL));
    fill.Char.AsciiChar = '+';
    CHECK(ScrollConsoleScreenBufferA(b, &src, NULL, at(5, 16), &fill) && cells_are(b, 0, 16, L"+++"));

    /* sizes and the window */
    CHECK(SetConsoleScreenBufferSize(b, at(W + 20, H + 5)) && GetConsoleScreenBufferInfo(b, &info) && info.dwSize.X == W + 20 && info.dwSize.Y == H + 5);
    CHECK(cells_are(b, 0, 12, L"AB"));   /* the content stays */
    SetLastError(0);
    CHECK(!SetConsoleScreenBufferSize(b, at(10, 5)) && GetLastError() == ERROR_INVALID_PARAMETER);
    SMALL_RECT win = { 10, 5, (short)(W + 9), (short)(H + 4) };
    CHECK(SetConsoleWindowInfo(b, TRUE, &win) && GetConsoleScreenBufferInfo(b, &info) && info.srWindow.Left == 10 && info.srWindow.Bottom == H + 4);
    SMALL_RECT bad = { 0, 0, (short)(W + 40), 3 };
    SetLastError(0);
    CHECK(!SetConsoleWindowInfo(b, TRUE, &bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetLargestConsoleWindowSize(b).X > 0);
    SetLastError(0);
    CHECK(GetLargestConsoleWindowSize((HANDLE)(ULONG_PTR)0xdead0).X == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SetConsoleActiveScreenBuffer(b));
    SetLastError(0);
    CHECK(!SetConsoleActiveScreenBuffer((HANDLE)(ULONG_PTR)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CloseHandle(b));

    /* titles: the program's path, then what was set */
    WCHAR t[MAX_PATH]; char ta[MAX_PATH];
    CHECK(GetConsoleOriginalTitleW(t, MAX_PATH) && wcsstr(t, L"console.exe"));
    CHECK(SetConsoleTitleW(L"Titania test") && GetConsoleTitleW(t, MAX_PATH) == 12 && !wcscmp(t, L"Titania test"));
    /* Win11 26100 (kernel32:console:4293,4326): GetConsoleTitleW returns full title length even when truncated. */
    CHECK(GetConsoleTitleA(ta, MAX_PATH) == 12 && !strcmp(ta, "Titania test") && GetConsoleTitleW(t, 5) == 12 && !wcscmp(t, L"Tita"));
    CHECK(GetConsoleOriginalTitleA(ta, MAX_PATH) && strstr(ta, "console.exe"));
    CHECK(SetConsoleTitleA("ansi title") && GetConsoleTitleW(t, MAX_PATH) == 10);
    SetLastError(0);
    CHECK(!SetConsoleTitleW(NULL) && GetLastError() == ERROR_INVALID_ACCESS);   /* sweep125 conbuf.SetConsoleTitleW.null: 0/12 */
    SetLastError(0);
    CHECK(GetConsoleTitleW(t, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* GetCurrentConsoleFont(Ex), GetConsoleFontSize, GetConsoleDisplayMode (they were unresolved) */
static void test_fonts_display(BOOL tty)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_FONT_INFO fi; CONSOLE_FONT_INFOEX fx; DWORD mode = 0xdead;
    if (!tty) {   /* no terminal: no console, stdout no screen buffer */
        SetLastError(0);
        CHECK(!GetConsoleDisplayMode(&mode) && GetLastError() == ERROR_INVALID_HANDLE && mode == 0xdead);
        SetLastError(0);
        CHECK(!GetCurrentConsoleFont(out, FALSE, &fi) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!GetCurrentConsoleFont((HANDLE)(ULONG_PTR)0xdead0, FALSE, &fi) && GetLastError() == ERROR_INVALID_HANDLE);
        /* an off-screen screen buffer has the default font */
        HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        CHECK(sb != INVALID_HANDLE_VALUE);
        out = sb;
    }
    else CHECK(GetConsoleDisplayMode(&mode) && mode == 0);   /* windowed */
    memset(&fi, 0xcc, sizeof fi);
    CHECK(GetCurrentConsoleFont(out, FALSE, &fi) && fi.nFont == 0 && fi.dwFontSize.X > 0 && fi.dwFontSize.Y > 0);
    if (!tty) CHECK(fi.dwFontSize.X == 8 && fi.dwFontSize.Y == 16);
    /* Win11 26100 (kernel32:console:3976,3990,4002): GetCurrentConsoleFont(TRUE) returns max window size in cells (dwMaximumWindowSize). */
    CONSOLE_FONT_INFO fm;
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && GetCurrentConsoleFont(out, TRUE, &fm) &&
          fm.dwFontSize.X == csbi.dwMaximumWindowSize.X && fm.dwFontSize.Y == csbi.dwMaximumWindowSize.Y);
    COORD c = GetConsoleFontSize(out, 0);
    CHECK(c.X == fi.dwFontSize.X && c.Y == fi.dwFontSize.Y);
    /* Win10 1809+ / Win11 26100 (windows-26100-x86_64.tsv kernel32:console:4129): ignores font index, leaves LastError untouched */
    SetLastError(0xdeadbeef);
    c = GetConsoleFontSize(out, 7);
    CHECK(c.X == fi.dwFontSize.X && c.Y == fi.dwFontSize.Y && GetLastError() == 0xdeadbeef);
    memset(&fx, 0, sizeof fx); fx.cbSize = sizeof fx;
    CHECK(GetCurrentConsoleFontEx(out, FALSE, &fx) && fx.nFont == 0 && fx.dwFontSize.Y == fi.dwFontSize.Y && fx.FontWeight == 400 && !wcscmp(fx.FaceName, L"Consolas"));
    fx.cbSize = sizeof fx - 2;
    SetLastError(0);
    CHECK(!GetCurrentConsoleFontEx(out, FALSE, &fx) && GetLastError() == ERROR_INVALID_PARAMETER);   /* wrong cbSize */
    fx.cbSize = sizeof fx;
    SetLastError(0);
    CHECK(!GetCurrentConsoleFontEx(GetStdHandle(STD_INPUT_HANDLE), FALSE, &fx) && GetLastError() == ERROR_INVALID_HANDLE);   /* not an output handle */
    if (!tty) CloseHandle(out);
}

struct con_read { HANDLE in; int kind; volatile LONG started; BOOL ok; DWORD err, n; };
static DWORD WINAPI con_read_thread(void *a)
{
    struct con_read *c = a; WCHAR w[16]; INPUT_RECORD r[4]; char b[16];
    InterlockedExchange(&c->started, 1);
    SetLastError(0);
    c->ok = c->kind == 0 ? ReadConsoleW(c->in, w, 16, &c->n, NULL) : c->kind == 1 ? ReadConsoleInputW(c->in, r, 4, &c->n) : ReadFile(c->in, b, sizeof b, &c->n, NULL);
    c->err = GetLastError();
    return 0;
}
/* argv[2] of "tty" and "ttysplit": a directory shared with whoever types; mark tells it NAME, the typist's own marks are awaited */
static const char *share;
static void mark(const char *name)
{
    char p[MAX_PATH];
    if (!share) return;
    snprintf(p, sizeof p, "%s/%s", share, name);
    CloseHandle(CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
}
/* "ttysplit" (a non-canonical terminal, read a byte at a time, typed "x\xc3" once "reading" is there, and "\xa9y\r" after
 * "cancelled"): a line read cancelled in the middle of the UTF-8 character keeps the bytes it took; the next read returns the
 * whole line */
static int test_split(HANDLE in)
{
    char typed[MAX_PATH];
    struct con_read c = { in, 0, 0, FALSE, 0, 99 };
    HANDLE t = CreateThread(NULL, 0, con_read_thread, &c, 0, NULL);
    while (!c.started) Sleep(1);
    mark("reading");
    snprintf(typed, sizeof typed, "%s/typed", share);
    for (int i = 0; i < 2000 && GetFileAttributesA(typed) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    CHECK(GetFileAttributesA(typed) != INVALID_FILE_ATTRIBUTES);
    Sleep(1500);   /* "x\xc3" has gone through script(1) and the terminal and was taken: nothing here shows when */
    CHECK(CancelSynchronousIo(t));
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && c.ok && c.n == 0 && c.err == ERROR_OPERATION_ABORTED);   /* sweep158 cancel.CancelSynchronousIo.ReadConsoleW.line: 1/995/0 */
    mark("cancelled");
    CloseHandle(t);
    WCHAR w[16]; DWORD got = 0;
    CHECK(ReadConsoleW(in, w, 16, &got, NULL));
    if (got != 5 || memcmp(w, L"x\x00e9y\r\n", 10)) { printf("    split read: %lu chars %#x %#x %#x\n", got, w[0], w[1], w[2]); fails++; }
    if (!fails) printf("CONSOLE SPLIT OK\n");
    return fails;
}
int main(int argc, char **argv)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    INPUT_RECORD rec[32]; DWORD n = 0;
    if (argc > 2) share = argv[2];
    if (argc > 2 && !strcmp(argv[1], "ttysplit")) return test_split(in);
    if (argc < 2 || strcmp(argv[1], "tty")) {
        /* stdin is </dev/null (NUL) here: Win11 26100 (S133-WO-53) returns ERROR_INVALID_FUNCTION for ReadConsoleInputW */
        SetLastError(0);
        CHECK(!ReadConsoleInputW(in, rec, 4, &n) && GetLastError() == ERROR_INVALID_FUNCTION && n == 0);
        SetLastError(0);
        CHECK(!PeekConsoleInputA(in, rec, 4, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!GetNumberOfConsoleInputEvents(in, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        INPUT_RECORD k = key('A', 'a', TRUE);
        SetLastError(0);
        CHECK(!WriteConsoleInputW(in, &k, 1, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!FlushConsoleInputBuffer((HANDLE)(ULONG_PTR)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
        /* stdout is not a terminal: not a screen buffer */
        CONSOLE_SCREEN_BUFFER_INFO si;
        SetLastError(0);
        CHECK(!GetConsoleScreenBufferInfo(out, &si) && GetLastError() == ERROR_INVALID_HANDLE);
        test_screen_buffer();
        test_fonts_display(FALSE);
        if (!fails) printf("CONSOLE OK\n");
        return fails;
    }

    test_fonts_display(TRUE);
    /* ---- errors on a real console ---- */
    SetLastError(0);
    CHECK(!ReadConsoleInputW(out, rec, 4, &n) && GetLastError() == ERROR_INVALID_HANDLE);     /* an output handle */
    SetLastError(0);
    CHECK(!ReadConsoleInputW(in, NULL, 4, &n) && GetLastError() == ERROR_NOACCESS);   /* sweep118 300 (both arches): 0/998 */
    CHECK(ReadConsoleInputW(in, rec, 0, &n) && n == 0);

    /* ---- keys typed into the terminal: a, B (Shift), Up (enhanced), F5, Enter ---- */
    printf("CONSOLE READY\n"); fflush(stdout);   /* run_tests.sh types from here on */
    WORD want_vk[] = { 'A', 'B', VK_UP, VK_F5, VK_RETURN };
    int seen = 0;
    DWORD t0 = GetTickCount();
    while (seen < 5 && GetTickCount() - t0 < 15000) {
        DWORD avail = 0;
        CHECK(GetNumberOfConsoleInputEvents(in, &avail));
        if (!avail) { mark("reading"); Sleep(20); continue; }
        CHECK(PeekConsoleInputW(in, rec, 1, &n) && n == 1);
        DWORD again = 0;
        CHECK(GetNumberOfConsoleInputEvents(in, &again) && again >= avail);                     /* peeking does not remove */
        CHECK(ReadConsoleInputW(in, rec, 32, &n) && n >= 1);
        for (DWORD i = 0; i < n; i++) {
            KEY_EVENT_RECORD *k = &rec[i].Event.KeyEvent;
            if (rec[i].EventType != KEY_EVENT || !k->bKeyDown || seen >= 5) continue;
            if (k->wVirtualKeyCode != want_vk[seen]) { printf("    key %d: vk %#x char %#x state %#lx\n", seen, k->wVirtualKeyCode, k->uChar.UnicodeChar, k->dwControlKeyState); fails++; seen++; continue; }
            switch (seen) {
            case 0: CHECK(k->uChar.UnicodeChar == 'a' && !(k->dwControlKeyState & SHIFT_PRESSED) && k->wVirtualScanCode == 0x1E); break;
            case 1: CHECK(k->uChar.UnicodeChar == 'B' && (k->dwControlKeyState & SHIFT_PRESSED)); break;
            case 2: CHECK(k->uChar.UnicodeChar == 0 && (k->dwControlKeyState & ENHANCED_KEY)); break;
            case 3: CHECK(k->uChar.UnicodeChar == 0 && k->wVirtualScanCode == 0x3F); break;
            case 4: CHECK(k->uChar.UnicodeChar == '\r'); break;
            }
            seen++;
        }
    }
    CHECK(seen == 5);

    /* ---- WriteConsoleInput: injected records come back, A and W ---- */
    INPUT_RECORD inj[4] = { key('H', 'h', TRUE), key('H', 'h', FALSE), key('I', 'i', TRUE), key(VK_RETURN, '\r', TRUE) };
    CHECK(WriteConsoleInputW(in, inj, 2, &n) && n == 2);
    DWORD cnt = 0;
    CHECK(GetNumberOfConsoleInputEvents(in, &cnt) && cnt >= 2);
    CHECK(PeekConsoleInputA(in, rec, 1, &n) && n == 1 && rec[0].Event.KeyEvent.uChar.AsciiChar == 'h');
    CHECK(ReadConsoleInputA(in, rec, 2, &n) && n == 2 && rec[0].Event.KeyEvent.wVirtualKeyCode == 'H' && !rec[1].Event.KeyEvent.bKeyDown);
    CHECK(WriteConsoleInputW(in, inj, 4, &n) && FlushConsoleInputBuffer(in) && GetNumberOfConsoleInputEvents(in, &cnt) && cnt == 0);
    /* ReadConsoleW takes injected keys: "hi\r" -> "hi\r\n" in line mode */
    CHECK(WriteConsoleInputW(in, inj, 4, &n) && n == 4);
    WCHAR line[16]; DWORD got = 0;
    CHECK(ReadConsoleW(in, line, 16, &got, NULL) && got == 4 && !memcmp(line, L"hi\r\n", 8));
    /* Windows Server 2025 10.0.26100.34034, sweep118_win26100_{x64,x86}.tsv 276 (console.WriteConsoleInputW.null): 0/998 */
    SetLastError(0);
    CHECK(!WriteConsoleInputW(in, NULL, 1, &n) && GetLastError() == ERROR_NOACCESS);

    /* ---- CancelSynchronousIo ends a read that waits for the terminal (nothing more is typed): ReadConsoleW,
       ReadConsoleInputW, ReadFile; the console stays usable ---- */
    for (int k = 0; k < 3; k++) {
        struct con_read c = { in, k, 0, k != 0, 0, 99 };
        HANDLE t = CreateThread(NULL, 0, con_read_thread, &c, 0, NULL);
        while (!c.started) Sleep(1);
        DWORD c0 = GetTickCount(); BOOL done;
        while (!(done = CancelSynchronousIo(t)) && GetLastError() == ERROR_NOT_FOUND && GetTickCount() - c0 < 5000) Sleep(1);
        CHECK(done);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CloseHandle(t);
        /* sweep158 (10.0.26100.34034) cancel.CancelSynchronousIo.*: ReadConsoleW 1/995 with 0 characters, the others 0/995 */
        if (c.ok == (k == 0) && c.n == 0 && c.err == ERROR_OPERATION_ABORTED) continue;
        printf("    cancelled read %d: ok %d error %lu\n", k, c.ok, c.err); fails++;
    }
    CHECK(WriteConsoleInputW(in, inj, 4, &n) && ReadConsoleW(in, line, 16, &got, NULL) && got == 4);

    /* ---- the terminal's screen buffer: its size, the cursor following the text ---- */
    CONSOLE_SCREEN_BUFFER_INFO si, si2;
    CHECK(GetConsoleScreenBufferInfo(out, &si) && si.dwSize.X > 0 && si.dwSize.Y > 0);
    CHECK(SetConsoleCursorPosition(out, at(0, si.dwSize.Y - 2)));
    CHECK(WriteConsoleW(out, L"xy", 2, &n, NULL) && WriteFile(out, "z", 1, &n, NULL));
    CHECK(GetConsoleScreenBufferInfo(out, &si2) && si2.dwCursorPosition.X == 3 && si2.dwCursorPosition.Y == si.dwSize.Y - 2);
    CHECK(cells_are(out, 0, si.dwSize.Y - 2, L"xyz"));
    CHECK(FillConsoleOutputCharacterW(out, L'-', 4, at(0, si.dwSize.Y - 1), &n) && n == 4 && cells_are(out, 0, si.dwSize.Y - 1, L"----"));
    CHECK(SetConsoleTextAttribute(out, 0x0A) && SetConsoleTextAttribute(out, 0x07));
    DWORD om = 0;
    CHECK(GetConsoleMode(out, &om) && (om & ENABLE_PROCESSED_OUTPUT));
    WriteConsoleW(out, L"\r\n", 2, &n, NULL);

    test_screen_buffer();
    if (!fails) printf("CONSOLE OK\n");
    return fails;
}
