/* Console input as recorded on Windows Server 2025 10.0.26100.34034, both arches: sweep133/135 (group con), sweep120 (conread),
 * sweep119 (concount), sweep125 (conbuf). Each expected string is the row's text.
 *  default: a console without a terminal (stdin is /dev/null)
 *  tty:     on a pseudo terminal, typed at by console_pty_1440.py: "@name" asks for the input of that name
 *  jobs:    the parts of console_pty_1440.py --jobs: signals, other processes on the same terminal
 *  bench:   times, for a comparison of two builds */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <conio.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
static HANDLE in;
enum { P = ENABLE_PROCESSED_INPUT, L = ENABLE_LINE_INPUT, LINE = P | L };
#define MIX L"\x00E9\xD83D\xDE00\x4E2D" L"a\r"   /* e acute, an emoji, a Chinese character */
#define KANA L"\x3042\x3044" L"a\r"

static jmp_buf av_jmp;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(av_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#define CHECK_RAISES(call) do { \
    void *veh = AddVectoredExceptionHandler(1, on_av); \
    if (!setjmp(av_jmp)) { int ok = (int)(call); printf("FAIL line %d: %s = %d (error %lu), no exception\n", __LINE__, #call, ok, GetLastError()); fails++; } \
    RemoveVectoredExceptionHandler(veh); } while (0)

/* a key-down and a key-up for each character, one call for each */
static void type(const WCHAR *s)
{
    for (; *s; s++) {
        INPUT_RECORD r[2] = { 0 };
        DWORD n = 0;
        r[0].EventType = r[1].EventType = KEY_EVENT;
        r[0].Event.KeyEvent.bKeyDown = TRUE;
        r[0].Event.KeyEvent.wRepeatCount = r[1].Event.KeyEvent.wRepeatCount = 1;
        r[0].Event.KeyEvent.uChar.UnicodeChar = r[1].Event.KeyEvent.uChar.UnicodeChar = *s;
        r[0].Event.KeyEvent.wVirtualKeyCode = r[1].Event.KeyEvent.wVirtualKeyCode = *s == '\r' ? VK_RETURN : 0;
        CHECK(WriteConsoleInputW(in, r, 2, &n) && n == 2);
    }
}
static DWORD events(void) { DWORD n = 99; CHECK(GetNumberOfConsoleInputEvents(in, &n)); return n; }

/* ---- reads: "count:bytes" or "count:characters" ---- */
typedef struct { int wide; DWORD want, n; BOOL ret; BYTE b[256]; } Rd;   /* wide 1: ReadConsoleW, 2: ReadConsoleA */
static DWORD WINAPI reader(void *a)
{
    Rd *r = a;
    SetLastError(0x1234);
    r->ret = r->wide == 1 ? ReadConsoleW(in, r->b, r->want, &r->n, NULL) : r->wide ? ReadConsoleA(in, r->b, r->want, &r->n, NULL) : ReadFile(in, r->b, r->want, &r->n, NULL);
    CHECK(!r->ret || GetLastError() == 0x1234);   /* a read that succeeds leaves it alone (sweep158 echo.*, ctrl.*: "kept") */
    return 0;
}
static void show(const Rd *r, char *out)
{
    out += sprintf(out, r->ret ? "%lu:" : "failed:", r->n);
    for (DWORD i = 0; i < r->n && i < 64; i++) out += r->wide == 1 ? sprintf(out, "%04X", ((const WCHAR *)r->b)[i]) : sprintf(out, "%02X", r->b[i]);
    strcpy(out, " ");
}
/* the reads of one row; the one that waits gets a typed "z" and Enter */
static void row(int line, UINT cp, const WCHAR *text, const char *steps, const char *want)
{
    char got[1200] = "";
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleCP(cp));
    for (const char *s = steps; *s; ) {   /* "L4 " a line read of 4, "R4" raw, "l4" without PROCESSED_INPUT, "wL4" ReadConsoleW, "aL4" ReadConsoleA */
        static Rd r;
        int wide = *s == 'w' ? 1 : *s == 'a' ? 2 : 0, used = 0;
        char m;
        s += wide != 0;
        memset(&r, 0, sizeof r);
        r.wide = wide;
        sscanf(s, "%c%lu %n", &m, &r.want, &used);
        s += used;
        CHECK(SetConsoleMode(in, m == 'L' ? LINE : m == 'l' ? L : m == 'r' ? 0 : P));
        if (text) { type(text); text = NULL; }
        HANDLE t = CreateThread(NULL, 0, reader, &r, 0, NULL);
        if (WaitForSingleObject(t, *s ? 10000 : 300)) {
            strcat(got, "waits,");
            type(L"z\r");
            CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        }
        CloseHandle(t);
        show(&r, got + strlen(got));
    }
    if (strcmp(got, want)) { printf("FAIL line %d: %s\n    got  %s\n    want %s\n", line, steps, got, want); fails++; }
}
#define ROW(cp, text, steps, want) row(__LINE__, cp, text, steps, want)

static void test_reads(void)
{
    /* con.utf8.mixed.*: a character cut by the end of the buffer. The rest is first in the next read; an emoji cut in line mode
     * is followed by one replacement character more, in raw mode each half of it is one */
    ROW(65001, MIX, "L1 L1 L1 L1 L1 L1 L1 L1 L1 L1 L1 L1 L1 L1 L1", "1:C3 1:A9 1:F0 1:9F 1:98 1:80 1:EF 1:BF 1:BD 1:E4 1:B8 1:AD 1:61 1:0D 1:0A ");
    ROW(65001, MIX, "L2 L2 L2 L2 L2 L2 L2 L2", "2:C3A9 2:F09F 2:9880 2:EFBF 2:BDE4 2:B8AD 2:610D 1:0A ");
    ROW(65001, MIX, "L3 L3 L3 L3 L3", "3:C3A9F0 3:9F9880 3:EFBFBD 3:E4B8AD 3:610D0A ");
    ROW(65001, MIX, "L4 L4 L4 L4", "4:C3A9F09F 4:9880EFBF 4:BDE4B8AD 3:610D0A ");
    ROW(65001, MIX, "L64 L64", "12:C3A9F09F9880E4B8AD610D0A waits,3:7A0D0A ");
    ROW(65001, L"\xD83D\xDE00\r", "L3 L3 L3", "3:F09F98 3:80EFBF 3:BD0D0A ");
    ROW(65001, L"\x4E2D\r", "L2 L2 L2", "2:E4B8 2:AD0D 1:0A ");
    ROW(437, MIX, "L1 L1 L1 L1 L1 L1 L1 L1", "1:82 1:3F 1:3F 1:3F 1:3F 1:61 1:0D 1:0A ");
    ROW(65001, MIX, "R1 R1 R1 R1 R1 R1 R1 R1 R1 R1 R1 R1 R1", "1:C3 1:A9 1:EF 1:BF 1:BD 1:EF 1:BF 1:BD 1:E4 1:B8 1:AD 1:61 1:0D ");
    ROW(65001, MIX, "R2 R2 R2 R2 R2 R2 R2 R2", "2:C3A9 2:EFBF 2:BDEF 2:BFBD 2:E4B8 2:AD61 1:0D waits,1:7A ");
    ROW(65001, MIX, "R64 R64", "13:C3A9EFBFBDEFBFBDE4B8AD610D waits,1:7A ");
    ROW(65001, MIX, "wL1 wL1 wL1 wL1 wL1 wL1 wL1 wL1", "1:00E9 1:D83D 1:DE00 1:4E2D 1:0061 1:000D 1:000A waits,1:007A ");
    ROW(65001, MIX, "wR1 wR1 wR1 wR1 wR1 wR1 wR1", "1:00E9 1:D83D 1:DE00 1:4E2D 1:0061 1:000D waits,1:007A ");
    /* sweep148 con2.utf8.emoji_abc.line.*: where the next read goes on after a pair, when the line did not fit */
#define EMOJI L"\xD83D\xDE00" L"abc\r"
    ROW(65001, EMOJI, "L4 L4 L4", "4:F09F9880 4:EFBFBD61 4:62630D0A ");
    ROW(65001, EMOJI, "L6 L6", "6:F09F98806162 4:62630D0A ");
    ROW(65001, EMOJI, "L5 L5", "5:F09F988061 5:6162630D0A ");
    ROW(65001, EMOJI, "aL4 aL4 aL4", "4:F09F9880 4:EFBFBD61 4:62630D0A ");
    ROW(65001, EMOJI, "aL6 aL6", "6:F09F98806162 4:62630D0A ");
    ROW(65001, EMOJI, "wL4 wL4", "4:D83DDE0000610062 3:0063000D000A ");
    /* sweep148 con2.cp932.kana.* */
    ROW(932, KANA, "L1 L1 L1 L1 L1 L1 L1", "1:82 1:A0 1:82 1:A2 1:61 1:0D 1:0A ");
    ROW(932, KANA, "aL1 aL1 aL1 aL1 aL1 aL1 aL1", "1:82 1:A0 1:82 1:A2 1:61 1:0D 1:0A ");
    ROW(932, KANA, "L3 L3 L3", "3:82A082 3:A2610D 1:0A ");
    ROW(932, KANA, "R1 R1 R1 R1 R1 R1", "1:82 1:A0 1:82 1:A2 1:61 1:0D ");
    ROW(932, KANA, "L64", "7:82A082A2610D0A ");
    /* con.ctrl_z.*: Ctrl+Z at the start of what ReadFile takes is the end of the input: 0 bytes, what came with it is gone */
    ROW(437, L"\x1A" L"abc\r", "L64 L64", "0: waits,3:7A0D0A ");
    ROW(437, L"\x1A" L"abc\r", "L2 L2 L2", "0: 2:6263 2:0D0A ");
    ROW(437, L"ab\x1A" L"c\r", "L64", "6:61621A630D0A ");
    ROW(437, L"ab\r\x1A\rcd\r", "L64 L64 L64", "4:61620D0A 0: 4:63640D0A ");
    ROW(437, L"\x1A" L"abc\r", "l64 l64", "0: waits,2:7A0D ");   /* Enter is \r alone without ENABLE_PROCESSED_INPUT */
    ROW(437, L"\x1A" L"abc\r", "R64 R64", "0: waits,1:7A ");
    ROW(437, L"\x1A" L"abc\r", "wL64", "6:001A006100620063000D000A ");
    /* conread.*: the rest of a line is text for every later read, in raw mode too, and in the middle of a character */
    ROW(65001, L"\xE9\xE9\r", "L3 R3 L16", "3:C3A9C3 3:A90D0A waits,3:7A0D0A ");
    ROW(65001, L"\xE9\xE9\xE9\r", "L2 R4 R16", "2:C3A9 4:C3A9C3A9 2:0D0A ");
    ROW(65001, L"\xE9\r", "L3 R3", "3:C3A90D 1:0A ");
    ROW(437, L"abcd\r", "L2 R2 L16", "2:6162 2:6364 2:0D0A ");
    ROW(437, L"abcd\r", "L2 R16 R16", "2:6162 4:63640D0A waits,1:7A ");
    ROW(437, L"abcd\r", "R2 L16", "2:6162 4:63640D0A ");
    ROW(437, L"abcd\r", "wL2 wR16 wL16", "2:00610062 4:00630064000D000A waits,3:007A000D000A ");
    /* a line longer than one read's 1024 characters came in two "lines" */
    static WCHAR longline[3002];
    for (int i = 0; i < 3000; i++) longline[i] = (WCHAR)('a' + i % 26);
    longline[3000] = '\r';
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleCP(437) && SetConsoleMode(in, LINE));
    type(longline);
    static char big[4096];
    DWORD n = 0;
    CHECK(ReadFile(in, big, sizeof big, &n, NULL) && n == 3002 && big[2999] == 'a' + 2999 % 26 && big[3001] == '\n');
}

/* ---- con.waiting_in_*: a thread waits, WriteConsoleInputW writes one kind of record ---- */
static const char *const wait_name[] = { "ReadConsoleW line", "ReadFile line", "ReadConsoleW raw", "ReadFile raw", "ReadConsoleInputW", "ReadConsoleInputA", "WaitForSingleObject", "WaitForMultipleObjects" };
static struct { int kind; Rd r; INPUT_RECORD rec[8]; DWORD n, ret; } w;
static DWORD WINAPI waiting(void *a)
{
    (void)a;
    if (w.kind < 4) return reader(&w.r);
    if (w.kind == 4) w.ret = ReadConsoleInputW(in, w.rec, 8, &w.n);
    if (w.kind == 5) w.ret = ReadConsoleInputA(in, w.rec, 8, &w.n);
    if (w.kind == 6) w.ret = WaitForSingleObject(in, 20000);
    if (w.kind == 7) {
        HANDLE h[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), in };
        w.ret = WaitForMultipleObjects(2, h, FALSE, 20000) - 1;
        CloseHandle(h[0]);
    }
    return 0;
}
static void test_waits(void)
{
    /* what the reader got from a and Enter; from a; after z and Enter (when the record did not wake it) */
    static const char *const text[4][3] = {
        { "3:0061000D000A ", "4:0061007A000D000A ", "3:007A000D000A " }, { "3:610D0A ", "4:617A0D0A ", "3:7A0D0A " },
        { "2:0061000D ", "1:0061 ", "1:007A " }, { "2:610D ", "1:61 ", "1:7A " },
    };
    SetConsoleCP(65001);
    for (int i = 0; i < 8; i++) for (int k = 0; k < 6; k++) {   /* a and Enter (4 records), a, focus, mouse, Shift, a key-up */
        INPUT_RECORD r[4] = { 0 };
        DWORD n = 0, cnt = 1;
        char got[300];
        CHECK(FlushConsoleInputBuffer(in) && SetConsoleMode(in, i < 2 ? LINE : 0));
        memset(&w, 0, sizeof w); w.kind = i; w.r.wide = i == 0 || i == 2; w.r.want = 16;
        HANDLE t = CreateThread(NULL, 0, waiting, NULL, 0, NULL);
        CHECK(WaitForSingleObject(t, 40) == WAIT_TIMEOUT);
        r[0].EventType = KEY_EVENT; r[0].Event.KeyEvent.bKeyDown = k != 5; r[0].Event.KeyEvent.wRepeatCount = 1;
        r[0].Event.KeyEvent.uChar.UnicodeChar = L'a'; r[0].Event.KeyEvent.wVirtualKeyCode = 'A';
        if (k == 0) { r[1] = r[0]; r[1].Event.KeyEvent.bKeyDown = FALSE; r[2] = r[0]; r[2].Event.KeyEvent.uChar.UnicodeChar = L'\r'; r[2].Event.KeyEvent.wVirtualKeyCode = VK_RETURN; r[3] = r[2]; r[3].Event.KeyEvent.bKeyDown = FALSE; cnt = 4; }
        if (k == 2) { memset(r, 0, sizeof r); r[0].EventType = FOCUS_EVENT; r[0].Event.FocusEvent.bSetFocus = TRUE; }
        if (k == 3) { memset(r, 0, sizeof r); r[0].EventType = MOUSE_EVENT; r[0].Event.MouseEvent.dwMousePosition.X = 1; r[0].Event.MouseEvent.dwEventFlags = MOUSE_MOVED; }
        if (k == 4) { r[0].Event.KeyEvent.uChar.UnicodeChar = 0; r[0].Event.KeyEvent.wVirtualKeyCode = VK_SHIFT; r[0].Event.KeyEvent.dwControlKeyState = SHIFT_PRESSED; }
        CHECK(WriteConsoleInputW(in, r, cnt, &n) && n == cnt);
        const BOOL wakes = i >= 4 || k == 0 || (k == 1 && i >= 2);
        const BOOL woke = WaitForSingleObject(t, wakes ? 10000 : 30) == WAIT_OBJECT_0;
        if (woke != wakes) { printf("FAIL %s: record %d woke %d\n", wait_name[i], k, woke); fails++; }
        if (!woke) { type(L"z\r"); CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); }
        CloseHandle(t);
        if (i < 4) {
            show(&w.r, got);
            if (strcmp(got, text[i][k == 0 ? 0 : k == 1 ? 1 : 2])) { printf("FAIL %s: record %d gave %s\n", wait_name[i], k, got); fails++; }
        } else if (i < 6) CHECK(w.ret && w.n == cnt && w.rec[0].EventType == r[0].EventType && events() == 0);
        else CHECK(w.ret == 0 && events() == cnt && WaitForSingleObject(in, 0) == WAIT_OBJECT_0);
    }
    CHECK(FlushConsoleInputBuffer(in) && WaitForSingleObject(in, 0) == WAIT_TIMEOUT);
}

/* ---- concount.*, conbuf.*: null and unreadable pointers ---- */
static void test_pointers(void)
{
    char *none = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    HANDLE b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    const HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(none && b != INVALID_HANDLE_VALUE);
    const COORD o = { 0, 0 };
    WCHAR c; WORD a; char s[8]; DWORD n;
    INPUT_RECORD rec[2] = { 0 };
    rec[0].EventType = rec[1].EventType = KEY_EVENT;
    rec[0].Event.KeyEvent.bKeyDown = TRUE; rec[0].Event.KeyEvent.uChar.UnicodeChar = L'k';
    CHECK(SetConsoleMode(in, LINE));
#define CELL(x) (c = 0, ReadConsoleOutputCharacterW(b, &c, 1, o, &n) && n == 1 && c == (x))
#define ATTR(x) (a = 0, ReadConsoleOutputAttribute(b, &a, 1, o, &n) && n == 1 && a == (x))
    for (int i = 0; i < 2; i++) {
        DWORD *p = i ? (DWORD *)none : NULL;
        const WORD at = (WORD)(0x31 + i);
        /* the work is done, then the count's write raises */
        CHECK_RAISES(FillConsoleOutputCharacterW(b, L'p' + i, 1, o, p)); CHECK(CELL(L'p' + i));
        CHECK_RAISES(FillConsoleOutputCharacterA(b, 'r' + i, 1, o, p)); CHECK(CELL(L'r' + i));
        CHECK_RAISES(FillConsoleOutputAttribute(b, at, 1, o, p)); CHECK(ATTR(at));
        CHECK_RAISES(WriteConsoleOutputCharacterW(b, i ? L"t" : L"u", 1, o, p)); CHECK(CELL(i ? L't' : L'u'));
        CHECK_RAISES(WriteConsoleOutputCharacterA(b, i ? "v" : "w", 1, o, p)); CHECK(CELL(i ? L'v' : L'w'));
        const WORD at2 = at + 16;
        CHECK_RAISES(WriteConsoleOutputAttribute(b, &at2, 1, o, p)); CHECK(ATTR(at2));
        c = 0; CHECK_RAISES(ReadConsoleOutputCharacterW(b, &c, 1, o, p)); CHECK(c == (i ? L'v' : L'w'));
        s[0] = 0; CHECK_RAISES(ReadConsoleOutputCharacterA(b, s, 1, o, p)); CHECK(s[0] == (i ? 'v' : 'w'));
        a = 0; CHECK_RAISES(ReadConsoleOutputAttribute(b, &a, 1, o, p)); CHECK(a == at2);
        CHECK(FlushConsoleInputBuffer(in));
        CHECK_RAISES(WriteConsoleInputW(in, rec, 1, p)); CHECK(events() == 1);
        rec[1].Event.KeyEvent.uChar.UnicodeChar = 0;
        CHECK_RAISES(PeekConsoleInputW(in, rec + 1, 1, p)); CHECK(events() == 1 && rec[1].Event.KeyEvent.uChar.UnicodeChar == L'k');
        CHECK_RAISES(ReadConsoleInputW(in, rec + 1, 1, p)); CHECK(events() == 0);
        CHECK_RAISES(GetConsoleMode(in, p));
        CHECK_RAISES(GetConsoleMode(b, p));
        CHECK_RAISES(GetNumberOfConsoleInputEvents(in, p));
        CHECK_RAISES(GetNumberOfConsoleMouseButtons(p));
        CHECK(SetConsoleCursorPosition(b, o));
        if (!i) { SetLastError(5); CHECK(WriteConsoleW(b, L"x", 1, p, NULL) && WriteConsoleA(b, "y", 1, p, NULL) && WriteFile(b, "z", 1, p, NULL) && GetLastError() == 5); }
        else { CHECK_RAISES(WriteConsoleW(b, L"x", 1, p, NULL)); CHECK(CELL(L'x')); }

        /* structures */
        const SMALL_RECT rc = { 0, 0, 1, 1 };
        const CHAR_INFO f = { { L'.' }, 7 };
        CHAR_INFO cells[4] = { 0 };
        const COORD two = { 2, 2 }, down = { 0, 1 };
        CHECK_RAISES(GetConsoleScreenBufferInfo(b, (void *)p));
        CHECK_RAISES(GetConsoleScreenBufferInfoEx(b, (void *)p));
        CHECK_RAISES(SetConsoleScreenBufferInfoEx(b, (void *)p));
        CHECK_RAISES(GetConsoleCursorInfo(b, (void *)p));
        CHECK_RAISES(SetConsoleCursorInfo(b, (void *)p));
        CHECK_RAISES(SetConsoleWindowInfo(b, TRUE, (void *)p));
        CHECK_RAISES(GetCurrentConsoleFont(b, FALSE, (void *)p));
        CHECK_RAISES(ScrollConsoleScreenBufferW(b, (void *)p, NULL, down, &f));
        CHECK_RAISES(ScrollConsoleScreenBufferW(b, &rc, NULL, down, (void *)p));
        if (i) CHECK_RAISES(ScrollConsoleScreenBufferW(b, &rc, (void *)p, down, &f));
        else CHECK(ScrollConsoleScreenBufferW(b, &rc, NULL, down, &f));
        CHECK_RAISES(WriteConsoleOutputW(b, cells, two, o, (void *)p));
        CHECK_RAISES(ReadConsoleOutputW(b, cells, two, o, (void *)p));

        /* buffers: 0 with 998, SetConsoleTitleW with 12 */
#define FAILS(call, e) do { n = 5555; SetLastError(0); CHECK(!(call) && GetLastError() == (e)); } while (0)
        const void *q = p;
        FAILS(ReadConsoleOutputCharacterW(b, (WCHAR *)q, 4, o, &n), 998); CHECK(n == 0);
        FAILS(ReadConsoleOutputAttribute(b, (WORD *)q, 4, o, &n), 998); CHECK(n == 0);
        FAILS(WriteConsoleOutputCharacterW(b, q, 4, o, &n), 998); CHECK(n == 0);
        FAILS(WriteConsoleOutputAttribute(b, q, 4, o, &n), 998); CHECK(n == 0);
        FAILS(WriteConsoleW(b, q, 4, &n, NULL), 998); CHECK(n == 5555);
        FAILS(WriteConsoleA(b, q, 4, &n, NULL), 998); CHECK(n == 5555);
        FAILS(WriteConsoleInputW(in, q, 1, &n), 998); CHECK(n == 0);
        FAILS(WriteConsoleInputW(NULL, q, 1, &n), 998);   /* Wine kernel32 console.c:1936, 2173 */
        FAILS(WriteConsoleInputA(NULL, q, 1, &n), 998);
        FAILS(WriteConsoleInputW(INVALID_HANDLE_VALUE, q, 1, &n), 6);
        FAILS(WriteConsoleInputW(NULL, rec, 1, &n), 6);
        FAILS(PeekConsoleInputW(in, (void *)q, 1, &n), 998); CHECK(n == 0);
        FAILS(SetConsoleTitleW(q), 12);
        FAILS(SetConsoleTitleA(q), 12);   /* sweep148 con3.SetConsoleTitleA.null, .noaccess */
        for (int k = 0; k < 3; k++) {     /* con3.PeekConsoleInputW.*, con3.ReadConsoleInputW.*: a null handle, an event, the console */
            const HANDLE hs[3] = { NULL, ev, in };
            FAILS(PeekConsoleInputW(hs[k], (void *)q, 1, &n), k == 1 ? 6 : 998); CHECK(n == 0);
            FAILS(PeekConsoleInputW(hs[k], (void *)readonly, 1, &n), k == 1 ? 6 : 998); CHECK(n == 0);
            FAILS(ReadConsoleInputW(hs[k], (void *)q, 1, &n), k == 2 ? 998 : 6); CHECK(n == 0);
            FAILS(ReadConsoleInputW(hs[k], (void *)readonly, 1, &n), k == 2 ? 998 : 6); CHECK(n == 0);
        }
        FAILS(GetConsoleTitleW((WCHAR *)q, 64), 998);
    }
    n = 99; SetLastError(0);
    CHECK(!ReadConsoleInputW(INVALID_HANDLE_VALUE, rec, 1, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0);
    CloseHandle(b); CloseHandle(ev);
    VirtualFree(none, 0, MEM_RELEASE); VirtualFree(readonly, 0, MEM_RELEASE);
}

/* ReadConsoleInputA: a character of several bytes is a record for each (conhost SplitToOem; bug: one '?'); what does not fit
 * the buffer is first in the next call */
static void test_ansi_records(void)
{
    INPUT_RECORD r[8];
    DWORD n = 0;
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleCP(65001));
    type(L"\x4E2D" L"b");
    CHECK(ReadConsoleInputA(in, r, 2, &n) && n == 2 && (BYTE)r[0].Event.KeyEvent.uChar.AsciiChar == 0xE4 && (BYTE)r[1].Event.KeyEvent.uChar.AsciiChar == 0xB8);
    CHECK(ReadConsoleInputA(in, r, 8, &n) && n == 6 && (BYTE)r[0].Event.KeyEvent.uChar.AsciiChar == 0xAD && r[0].Event.KeyEvent.bKeyDown &&
          !r[1].Event.KeyEvent.bKeyDown && r[4].Event.KeyEvent.uChar.AsciiChar == 'b');
    CHECK(events() == 0);
}

/* sweep148 con2.cp932.kana.*InputA_*: one record for each byte, "d82" down, "u82" up; the next one-record look at the queue
 * goes on inside the character, and removes nothing */
static void test_ansi_932(void)
{
    static const char *const want[] = { "8:d82 dA0 u82 uA0 d82 dA2 u82 uA2 ", "1:d82 ", "1:dA0 ", "8:d82 dA0 u82 uA0 d82 dA2 u82 uA2 ", "4:d61 u61 d0D u0D " };
    INPUT_RECORD r[8];
    DWORD n;
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleCP(932));
    type(KANA);
    for (int i = 0; i < 5; i++) {
        char got[100], *o = got;
        const DWORD k = i == 1 || i == 2 ? 1 : 8;
        CHECK(i < 3 ? PeekConsoleInputA(in, r, k, &n) : ReadConsoleInputA(in, r, k, &n));
        o += sprintf(o, "%lu:", n);
        for (DWORD j = 0; j < n; j++) o += sprintf(o, "%c%02X ", r[j].Event.KeyEvent.bKeyDown ? 'd' : 'u', (BYTE)r[j].Event.KeyEvent.uChar.AsciiChar);
        if (strcmp(got, want[i])) { printf("FAIL cp932 records %d: %s\n", i, got); fails++; }
        if (i < 3) CHECK(events() == 8);
    }
    CHECK(events() == 0);
}

/* sweep158 echo.typed_ahead.*: the mode of the read decides whether what was typed before is shown, not the mode at that time */
static void test_echo_ahead(void)
{
    const HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    const COORD z = { 0, 0 };
    CHECK(out != INVALID_HANDLE_VALUE && SetConsoleCP(437));
    for (int i = 0; i < 4; i++) {
        static Rd r;
        WCHAR before[9] = L"", after[9] = L"";
        char got[40];
        DWORD n;
        CHECK(FillConsoleOutputCharacterW(out, L' ', 8, z, &n) && SetConsoleCursorPosition(out, z) && FlushConsoleInputBuffer(in));
        CHECK(SetConsoleMode(in, i / 2 ? LINE | ENABLE_ECHO_INPUT : LINE));
        type(L"xyz\r");
        CHECK(ReadConsoleOutputCharacterW(out, before, 8, z, &n) && !wcscmp(before, L"        "));
        CHECK(SetConsoleMode(in, i % 2 ? LINE | ENABLE_ECHO_INPUT : LINE));
        memset(&r, 0, sizeof r); r.want = 32; reader(&r); show(&r, got);
        CHECK(!strcmp(got, "5:78797A0D0A "));
        CHECK(ReadConsoleOutputCharacterW(out, after, 8, z, &n) && !wcscmp(after, i % 2 ? L"xyz     " : L"        "));
    }
    CloseHandle(out);
}

/* a character cut between two writes to a screen buffer is one character (conhost keeps the first part; codepage.c conwrite
 * tests the same on a terminal) */
static void test_split_writes(void)
{
    HANDLE b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    const COORD o = { 0, 0 };
    CONSOLE_SCREEN_BUFFER_INFO si;
    const UINT cp = GetConsoleOutputCP();
    WCHAR c[4];
    DWORD n;
    for (int i = 0; i < 4; i++) {
        const char *s = i & 1 ? "\x82\xA0z" : "\xE4\xB8\xADz";   /* one byte in each call */
        CHECK(SetConsoleOutputCP(i & 1 ? 932 : 65001) && SetConsoleCursorPosition(b, o));
        for (; *s; s++) CHECK((i < 2 ? WriteFile(b, s, 1, &n, NULL) : WriteConsoleA(b, s, 1, &n, NULL)) && n == 1);
        memset(c, 0, sizeof c);
        CHECK(GetConsoleScreenBufferInfo(b, &si) && ReadConsoleOutputCharacterW(b, c, 4, o, &n) && c[0] == (i & 1 ? 0x3042 : 0x4E2D));
        CHECK(c[si.dwCursorPosition.X - 1] == L'z' && si.dwCursorPosition.X <= 3);
    }
    CHECK(SetConsoleOutputCP(cp));
    CloseHandle(b);
}

/* _kbhit, _getch, _getwch take the console's events: characters byte by byte, 0xE0 or 0 and a code for a key without one */
static void test_conio(void)
{
    INPUT_RECORD r[2] = { 0 };
    DWORD n;
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleCP(65001));
    type(L"g\xE9\xE9");
    CHECK(_kbhit() && _getch() == 'g' && _getch() == 0xC3 && _getch() == 0xA9 && _getwch() == 0xE9);
    r[0].EventType = r[1].EventType = KEY_EVENT; r[0].Event.KeyEvent.bKeyDown = TRUE;
    r[0].Event.KeyEvent.wVirtualKeyCode = r[1].Event.KeyEvent.wVirtualKeyCode = VK_UP;
    r[0].Event.KeyEvent.wVirtualScanCode = r[1].Event.KeyEvent.wVirtualScanCode = 72;
    r[0].Event.KeyEvent.dwControlKeyState = r[1].Event.KeyEvent.dwControlKeyState = ENHANCED_KEY;
    CHECK(WriteConsoleInputW(in, r, 2, &n) && _kbhit() && _getch() == 0xE0 && _kbhit() && _getch() == 72);
    r[0].Event.KeyEvent.wVirtualKeyCode = VK_F5; r[0].Event.KeyEvent.wVirtualScanCode = 63; r[0].Event.KeyEvent.dwControlKeyState = 0;
    CHECK(WriteConsoleInputW(in, r, 1, &n) && _getwch() == 0 && _getwch() == 63);
}

/* ---- on a terminal ---- */
static int asks;
static void ask(const char *name)
{
    DWORD n; char s[40];
    /* the first output asks the terminal for the cursor position after its text: the test would act on a mark in that mode */
    if (!asks++ && getenv("SIGNS") && !getenv("TITANIA_TEST_TTY_WAIT")) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "go\n", 3, &n, NULL);
    sprintf(s, "@%s\n", name); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &n, NULL);
}
static DWORD WINAPI forever(void *a) { (void)a; INPUT_RECORD r; DWORD n; ReadConsoleInputW(in, &r, 1, &n); return 0; }
static DWORD run(const WCHAR *cmd)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    WCHAR line[100];
    DWORD code = 1000;
    if (!CreateProcessW(NULL, wcscpy(line, cmd), NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return code;
    if (WaitForSingleObject(pi.hProcess, 15000)) TerminateProcess(pi.hProcess, 1001);
    WaitForSingleObject(pi.hProcess, 5000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}
static int test_tty(void)
{
    static Rd r;
    char got[300];
    DWORD n = 0;
    INPUT_RECORD rec[16];
    CHECK(SetConsoleCP(65001) && FlushConsoleInputBuffer(in) && SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT));
    CHECK(WaitForSingleObject(in, 0) == WAIT_TIMEOUT);   /* (bug: a terminal's handle was always signaled) */
    for (int i = 0; i < 4; i++) {   /* a read that waits for the terminal gets records that the program writes */
        memset(&r, 0, sizeof r); r.wide = i & 1; r.want = 16;
        CHECK(FlushConsoleInputBuffer(in) && SetConsoleMode(in, i < 2 ? LINE : 0));
        HANDLE t = CreateThread(NULL, 0, reader, &r, 0, NULL);
        CHECK(WaitForSingleObject(t, 60) == WAIT_TIMEOUT);
        type(L"q\r");
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CloseHandle(t);
        show(&r, got);
        CHECK(!strcmp(got, i == 0 ? "3:710D0A " : i == 1 ? "3:0071000D000A " : i == 2 ? "1:71 " : "1:0071 "));
    }
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT));
    ask("key");    /* a typed key ends a wait, and is there once */
    CHECK(WaitForSingleObject(in, 20000) == WAIT_OBJECT_0);
    CHECK(ReadConsoleInputW(in, rec, 16, &n) && n == 2 && rec[0].Event.KeyEvent.uChar.UnicodeChar == L'k' && !rec[1].Event.KeyEvent.bKeyDown);
    CHECK(WaitForSingleObject(in, 50) == WAIT_TIMEOUT);
    ask("keys");   /* 300 keys in pieces, waits and reads in turn: none lost, none twice */
    int k = 0, bad = 0;
    while (k < 300 && WaitForSingleObject(in, 20000) == WAIT_OBJECT_0) {
        if (!ReadConsoleInputW(in, rec, 1 + k % 5, &n)) break;
        for (DWORD i = 0; i < n; i++) if (rec[i].EventType == KEY_EVENT && rec[i].Event.KeyEvent.bKeyDown) { bad += rec[i].Event.KeyEvent.uChar.UnicodeChar != (WCHAR)('a' + k % 26); k++; }
    }
    CHECK(k == 300 && !bad);
    CHECK(FlushConsoleInputBuffer(in));
    static const char *const want[] = { "3:C3A9F0 ", "3:9F9880 ", "3:EFBFBD ", "3:E4B8AD ", "3:610D0A " };
    ask("mix");    /* the rows of ROW(... "L3 L3 L3 L3 L3"), typed */
    for (int i = 0; i < 5; i++) { memset(&r, 0, sizeof r); r.want = 3; reader(&r); show(&r, got); if (strcmp(got, want[i])) { printf("FAIL typed read %d: %s\n", i, got); fails++; } }
    ask("ctrl_z");
    memset(&r, 0, sizeof r); r.want = 64; r.n = 9; reader(&r); show(&r, got); CHECK(!strcmp(got, "0: "));
    ask("line");   /* the rest of a typed line stays, also for a raw read and ReadConsoleA */
    memset(&r, 0, sizeof r); r.want = 2; reader(&r); show(&r, got); CHECK(!strcmp(got, "2:6162 "));
    CHECK(SetConsoleMode(in, 0));
    memset(&r, 0, sizeof r); r.want = 2; reader(&r); show(&r, got); CHECK(!strcmp(got, "2:6364 "));
    CHECK(ReadConsoleA(in, got, 16, &n, NULL) && n == 2 && got[0] == '\r' && got[1] == '\n');
    ask("raw");    /* raw mode: at once, without Enter, all that is there */
    memset(&r, 0, sizeof r); r.want = 16; r.wide = 1; reader(&r); CHECK(r.n >= 1 && ((WCHAR *)r.b)[0] == L'r');
    for (DWORD have = r.n; have < 3; have += r.n) reader(&r);
    ask("getch");
    CHECK(_getch() == 'a' && _getch() == 0xE0 && _getch() == 72 && _getwch() == 0xE9 && !_kbhit());
    /* a thread that ends in its read (TerminateThread) takes neither the terminal nor the next key with it */
    CHECK(FlushConsoleInputBuffer(in));   /* (the key-up of the last one) */
    HANDLE t = CreateThread(NULL, 0, forever, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT && TerminateThread(t, 1) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CloseHandle(t);
    ask("key");
    CHECK(ReadConsoleInputW(in, rec, 16, &n) && n == 2 && rec[0].Event.KeyEvent.uChar.UnicodeChar == L'k');
    CHECK(FlushConsoleInputBuffer(in) && SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT));
    CHECK(run(L"cmd.exe /c pause& exit 5") == 5);   /* cmd's pause and choice take one key, without Enter */
    ask("key");
    CHECK(run(L"cmd.exe /c choice /c nk") == 2);
    CHECK(run(L"cmd.exe /c choice /c nk /t 1 /d k") == 2);   /* (bug: waited for ever) */
    CHECK(SetConsoleMode(in, LINE));   /* no echo: console_pty_1440.py looks for the word */
    ask("secret");
    memset(&r, 0, sizeof r); r.want = 64; reader(&r); show(&r, got); CHECK(!strcmp(got, "8:7365637265740D0A "));
    printf(fails ? "%d failures\n" : "TEST_CONSOLE_INPUT_1440 TTY OK\n", fails);
    fflush(stdout);
    CloseHandle(CreateThread(NULL, 0, forever, NULL, 0, NULL));   /* its raw mode does not outlive the process */
    Sleep(60);
    return fails != 0;
}

/* ---- on a terminal, one process or a few for each case; console_pty_1440.py --jobs types, sends signals and looks ---- */
static void say(const char *f, const char *t) { char s[600]; DWORD n; sprintf(s, f, t); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &n, NULL); }
static HANDLE start(const char *args)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    char me[MAX_PATH], line[MAX_PATH + 60];
    GetModuleFileNameA(NULL, me, MAX_PATH);
    sprintf(line, "\"%s\" %s", me, args);
    if (!CreateProcessA(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { say("FAIL CreateProcess %s\n", args); return NULL; }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
/* <text>: what one read of a line gave */
static void read_line(const char *mark)
{
    char b[100] = "", t[120];
    DWORD n = 0;
    if (mark) ask(mark);
    if (!ReadFile(in, b, 90, &n, NULL)) sprintf(b, "error %lu", GetLastError());
    else if (n < 2 || b[n - 2] != '\r' || b[n - 1] != '\n') sprintf(b + n, "(no line end)");
    else b[n - 2] = 0;
    sprintf(t, "<%s>\n", b);
    say("%s", t);
}
static volatile LONG entered;
static DWORD WINAPI blocked(void *a)
{
    char b[16]; WCHAR w[16]; INPUT_RECORD r; DWORD n = 99;
    SetLastError(0);
    const int k = (int)(INT_PTR)a;
    entered = 1;
    const BOOL ok = k == 0 ? ReadFile(in, b, 16, &n, NULL) : k == 1 ? ReadConsoleA(in, b, 16, &n, NULL) : k == 2 ? ReadConsoleW(in, w, 16, &n, NULL) :
                    k == 3 ? ReadConsoleInputW(in, &r, 1, &n) : ReadConsoleInputA(in, &r, 1, &n);
    return n ? 1000000 + n : ok ? 10000 + GetLastError() : GetLastError();
}
/* the thread is at its read when this returns (bug of the test: 25 ms from CreateThread on were not enough under load) */
static HANDLE start_blocked(int k)
{
    entered = 0;
    HANDLE t = CreateThread(NULL, 0, blocked, (void *)(INT_PTR)k, 0, NULL);
    for (int i = 0; t && !entered && i < 3000; i++) Sleep(1);
    CHECK(entered);
    return t;
}
/* sweep158 cancel.{CancelIoEx,CancelSynchronousIo}.*: the read ends with last error 995 and nothing read; ReadConsoleA and
 * ReadConsoleW return TRUE, the others FALSE */
static void test_cancel(void)
{
    for (int i = 0; i < 40; i++) {   /* each kind of read, code page 437 and 65001, a line and raw */
        DWORD code = 1;
        const DWORD want = i % 5 == 1 || i % 5 == 2 ? 10995 : 995;
        CHECK(SetConsoleCP(i / 5 % 2 ? 65001 : 437) && SetConsoleMode(in, i / 10 % 2 ? 0 : LINE));
        HANDLE t = start_blocked(i % 5);
        CHECK(WaitForSingleObject(t, 25) == WAIT_TIMEOUT);
        const BOOL ok = i / 20 ? CancelSynchronousIo(t) : CancelIoEx(in, NULL);
        if (!ok || WaitForSingleObject(t, 3000) || !GetExitCodeThread(t, &code) || code != want) { printf("FAIL cancel %d: %d, the read ended with %lu\n", i, ok, code); fails++; }
        if (code == 1) { type(L"z\r"); WaitForSingleObject(t, 3000); }
        CloseHandle(t);
    }
    /* no read is left, also not one whose thread was terminated (bug: 1, for a pipe too) */
    HANDLE console = in, pw = NULL;
    for (int i = 0; i < 2; i++) {
        if (i) CHECK(CreatePipe(&in, &pw, NULL, 0));
        HANDLE t = start_blocked(0);
        CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT && TerminateThread(t, 1) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CloseHandle(t);
        SetLastError(0);
        CHECK(!CancelIoEx(in, NULL) && GetLastError() == ERROR_NOT_FOUND);
    }
    CloseHandle(in); CloseHandle(pw);
    in = console;
    CHECK(FlushConsoleInputBuffer(in));
}
/* console_pty_1440.py --jobs gives signs in place of times: files in %SIGNS% */
static BOOL have(const char *name) { char p[400]; const char *dir = getenv("SIGNS"); sprintf(p, "Z:%.300s%s", dir ? dir : "", name); return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static void sign(const char *name) { BOOL ok; for (int i = 0; !(ok = have(name)) && i < 4000; i++) Sleep(5); CHECK(ok); }
static void typed(void) { char s[20]; sprintf(s, "t%d", asks); sign(s); }   /* what the last ask asked for */
static DWORD WINAPI sign_event(void *ev) { sign("go"); SetEvent(ev); return 0; }
static DWORD WINAPI later(void *name) { Sleep(100); ask(name); return 0; }
static void ask_later(const char *name) { CloseHandle(CreateThread(NULL, 0, later, (void *)name, 0, NULL)); }
static void look(void)
{
    INPUT_RECORD r; DWORD n = 9;
    CHECK(WaitForSingleObject(in, 0) == WAIT_TIMEOUT && PeekConsoleInputW(in, &r, 1, &n) && !n && GetNumberOfConsoleInputEvents(in, &n) && !n);
}
/* ns that this thread was ready and had no CPU */
static ULONGLONG queued(HANDLE f)              /* (one read, near to what is measured) */
{
    char s[100];
    ULONGLONG ran, wait;
    DWORD n;
    if (!ReadFile(f, s, sizeof s - 1, &n, NULL)) n = 0;
    s[n] = 0;
    return sscanf(s, "%llu %llu", &ran, &wait) == 2 && ran ? wait : ~0ull;   /* (0: it never waited; bug: that was taken for a failed read) */
}
static DWORD WINAPI typed_line(void *a) { (void)a; sign("asked"); type(L"ab\r"); read_line(NULL); return 0; }
/* ends while a thread of it reads keys */
static void end(const char *how)
{
    SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
    CloseHandle(CreateThread(NULL, 0, blocked, (void *)3, 0, NULL));
    ask("ready");
    sign("go");
    if (!strcmp(how, "fastfail")) __fastfail(7);
    if (!strcmp(how, "FatalExit")) FatalExit(5);
    if (!strcmp(how, "LdrFastFailInLoaderCallout")) ((void (WINAPI *)(void))(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), how))();
    if (!strcmp(how, "exception")) *(volatile int *)16 = 1;
    Sleep(5000);
}
static BOOL WINAPI on_ctrl(DWORD ev) { say(ev == CTRL_C_EVENT ? "@again\n" : "FAIL event\n", ""); return TRUE; }
static volatile LONG hit;
static BOOL WINAPI on_hit(DWORD ev) { (void)ev; hit = 1; return TRUE; }
/* saves for 200 ms (the file savedEVENT in %SIGNS%), or never ends */
static const char *closing;
static BOOL WINAPI on_close(DWORD ev)
{
    char p[400];
    Sleep(*closing == 'h' ? INFINITE : 200);
    sprintf(p, "Z:%.300ssaved%lu", getenv("SIGNS"), ev);
    CloseHandle(CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
    return *closing == '1';
}
static int jobs(const char *what, const char *arg)
{
    INPUT_RECORD rec[16];
    char b[64];
    WCHAR wb[64];
    DWORD n = 0, m = 0;
    SetConsoleCP(65001);
    if (!strcmp(what, "read")) {               /* ends by a signal, or by a line */
        SetConsoleMode(in, !strcmp(arg, "line") ? LINE | ENABLE_ECHO_INPUT : LINE);
        ask("ready");
        if (!strcmp(arg, "wait")) WaitForSingleObject(in, 20000);
        if (!strcmp(arg, "events")) ReadConsoleInputW(in, rec, 16, &n);
        read_line(NULL);
    } else if (!strcmp(what, "ahead")) {       /* typed before the read */
        SetConsoleMode(in, LINE);
        ask("hidden");
        typed();
        read_line(NULL);
        SetConsoleMode(in, 0);
        ask("edit");
        typed();
        for (DWORD have = 0; have < 4; have += n) { CHECK(ReadConsoleW(in, wb + have, 32, &n, NULL)); if (have + n == 4) CHECK(!memcmp(wb, L"ab\bc", 8)); }
    } else if (!strcmp(what, "utf8")) {        /* a byte that is no UTF-8 takes no keys with it */
        SetConsoleMode(in, 0);
        ask("bad");
        int k = 0;
        static const WCHAR want[] = L"\xFFFD" L"abc!!\xFFFD\xFFFD" L"d\xE9.";
        while (want[k] && WaitForSingleObject(in, 3000) == WAIT_OBJECT_0 && ReadConsoleInputW(in, rec, 1, &n))
            if (rec[0].Event.KeyEvent.bKeyDown) { CHECK(rec[0].Event.KeyEvent.uChar.UnicodeChar == want[k]); k++; }
        CHECK(!want[k]);
    } else if (!strcmp(what, "cancel")) {
        test_cancel();
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        read_line("line");
    } else if (!strcmp(what, "handler")) {     /* Ctrl+C with a handler of its own: the next line is read as before */
        SetConsoleCtrlHandler(on_ctrl, TRUE);
        SetConsoleMode(in, LINE);
        ask("ready");
        for (int i = 0; i < 3; i++) if (ReadFile(in, b, 60, &n, NULL) && n) { b[n] = 0; say("<%s>\n", strtok(b, "\r\n")); break; }
    } else if (!strcmp(what, "close")) {       /* CTRL_CLOSE_EVENT; arg: what the handler returns, hang, none: it is gone again */
        closing = arg;
        CHECK(SetConsoleCtrlHandler(on_close, TRUE));
        if (*arg == 'n') CHECK(SetConsoleCtrlHandler(on_close, FALSE));
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        ask("ready");
        ReadFile(in, b, 60, &n, NULL);         /* (the terminal is closed: this end of the input ends no handler) */
        return 7;
    } else if (!strcmp(what, "attach")) {      /* leaves the console and comes back: the terminal shows what it writes */
        say("go\n", "");
        HANDLE child = start("jobs idle cw"), out = GetStdHandle(STD_OUTPUT_HANDLE);
        sign("go");                            /* (the child wrote its lines) */
        CHECK(FreeConsole() && AttachConsole(GetProcessId(child)));
        CHECK(WriteFile(out, "[old]\n", 6, &n, NULL));
        out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(out != INVALID_HANDLE_VALUE && WriteConsoleW(out, L"[new]\n", 6, &n, NULL));
        CHECK(TerminateProcess(child, 0) && WaitForSingleObject(child, 5000) == WAIT_OBJECT_0);
    } else if (!strcmp(what, "children")) {    /* one after the other. silent: this process writes nothing before, and reads a line after them */
        if (*arg == 'g') say("go\n", "");
        for (int i = 0; i < 4; i++) { HANDLE c = start("jobs cursor"); CHECK(WaitForSingleObject(c, 5000) == WAIT_OBJECT_0); CloseHandle(c); }
        if (*arg == 's') read_line(NULL);
    } else if (!strcmp(what, "nobody")) {      /* a batch file that nobody can answer (%BAT%), whose program ends as by Ctrl+C. arg: inputs, a letter each */
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; HANDLE end, null; char line[MAX_PATH + 60]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        sprintf(line, "cmd.exe /c %s", getenv("BAT"));
        null = CreateFileA("NUL", GENERIC_READ, 0, &sa, OPEN_EXISTING, 0, NULL);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = si.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
        for (; *arg; arg++) {                  /* n: NUL, w: the same with CREATE_NO_WINDOW, c: a console without a terminal, p: a pipe that stays open, which it waits for (cmd.c.input_pipe_empty_then_y) */
            si.hStdInput = null;
            if (*arg == 'c') si.hStdInput = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
            if (*arg == 'c') CHECK(GetConsoleMode(si.hStdInput, &m));
            if (*arg == 'p') { CHECK(CreatePipe(&si.hStdInput, &end, &sa, 0)); SetHandleInformation(end, HANDLE_FLAG_INHERIT, 0); }
            CHECK(CreateProcessA(NULL, line, NULL, NULL, TRUE, *arg == 'w' ? CREATE_NO_WINDOW : 0, NULL, NULL, &si, &pi));
            if (*arg == 'p') CHECK(WaitForSingleObject(pi.hProcess, 500) == WAIT_TIMEOUT && WriteFile(end, "n\r\n", 3, &n, NULL));
            const DWORD w = WaitForSingleObject(pi.hProcess, 3000);
            GetExitCodeProcess(pi.hProcess, &m);
            if (w || m != 3) { sprintf(b, "FAIL input %c: wait %lu, exit %lx\n", *arg, w, m); say("%s", b); fails++; }
            TerminateProcess(pi.hProcess, 1);
        }
    } else if (!strcmp(what, "sleep")) {       /* writes R, and L when nothing ended it. arg: it takes the event, writes H after 200 ms and ends with that code */
        const int code = atoi(arg);
        if (code) CHECK(SetConsoleCtrlHandler(on_hit, TRUE));
        CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "R", 1, &n, NULL));
        for (int i = 0; i < 400 && !hit; i++) Sleep(20);
        if (hit) { Sleep(200); CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "H", 1, &n, NULL)); return fails ? 99 : code; }
        CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "L", 1, &n, NULL));
    } else if (!strcmp(what, "group")) {       /* a generated event for the group of cmd /c PROGRAM ends both. arg: break, to a group of its own; c, to all. The same for a batch file (%BAT%), which goes on: stop; nul */
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; HANDLE r, w; char me[MAX_PATH], line[MAX_PATH + 60]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        const BOOL own = *arg == 'b' || *arg == 's', goes_on = *arg == 'n' || *arg == 's';
        CHECK(SetConsoleCtrlHandler(on_ctrl, TRUE) && CreatePipe(&r, &w, &sa, 0) && SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0));
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = CreateFileA("NUL", GENERIC_READ, 0, &sa, OPEN_EXISTING, 0, NULL);
        si.hStdOutput = w; si.hStdError = w;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        sprintf(line, goes_on ? "cmd.exe /c %s" : "cmd.exe /c \"%s\" jobs sleep", goes_on ? getenv("BAT") : me);
        CHECK(CreateProcessA(NULL, line, NULL, NULL, TRUE, own ? CREATE_NEW_PROCESS_GROUP : 0, NULL, NULL, &si, &pi));
        CloseHandle(w);
        CHECK(ReadFile(r, b, 1, &n, NULL) && n == 1 && b[0] == 'R');
        CHECK(GenerateConsoleCtrlEvent(own ? CTRL_BREAK_EVENT : CTRL_C_EVENT, own ? pi.dwProcessId : 0));
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &m) && m == (goes_on ? 3 : 0xC000013A));
        static char text[1000]; DWORD len = 0; /* cmd.batch.program.input_is_NUL, cmd.break.batch.input_is_NUL; else cmd.c.cmd_c.program, the end at once: nobody has the other side any more */
        while (len < 990 && ReadFile(r, text + len, 990 - len, &n, NULL) && n) len += n;
        if (strcmp(text, goes_on ? "^CTerminate batch job (Y/N)? \r\n[after] [-1073741510]\r\n" : "^C")) { say("FAIL output: %s\n", text); fails++; }
        TerminateProcess(pi.hProcess, 1);
    } else if (!strcmp(what, "cursor")) {
        CONSOLE_SCREEN_BUFFER_INFO i = { { 0 } };
        say("go\n", "");
        CHECK(GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &i));
        sprintf(b, "%d,%d", i.dwCursorPosition.X, i.dwCursorPosition.Y);
        say("<%s>\n", b);
    } else if (!strcmp(what, "stop")) {        /* Ctrl+Z while it reads nothing, without echo */
        SetConsoleMode(in, LINE);
        ask("ready");
        sign("go");
        read_line("cont");
    } else if (!strcmp(what, "hup")) {         /* the terminal is closed, SIGHUP ignored: the end of the input ends a wait */
        FILETIME x, k[2], u[2];
        const HANDLE h[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), in };
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        ask("ready");
        if (!strncmp(arg, "events", 6)) {      /* (bug: ReadConsoleInput never returned) */
            for (int i = 0; i < 2; i++) if (blocked((void *)(INT_PTR)(arg[6] ? 4 : 3)) != ERROR_INVALID_HANDLE) return 21 + i;
            return 0;
        }
        if (WaitForSingleObject(in, 10000)) return 11;
        if (WaitForSingleObject(in, 2000)) return 12;
        GetProcessTimes(GetCurrentProcess(), &x, &x, &k[0], &u[0]);
        if (WaitForMultipleObjects(2, h, TRUE, 500) != WAIT_TIMEOUT) return 13;
        GetProcessTimes(GetCurrentProcess(), &x, &x, &k[1], &u[1]);   /* (bug: the look for input went round and round meanwhile) */
        if (k[1].dwLowDateTime - k[0].dwLowDateTime + u[1].dwLowDateTime - u[0].dwLowDateTime > 1000000) return 14;
        if (ReadFile(in, b, 60, &n, NULL) && n) return 15;
        return 0;
    } else if (!strcmp(what, "race")) {        /* TITANIA_TEST_TTY_WAIT: a line typed while the terminal's mode changes, to a line's and to raw */
        SetConsoleMode(in, 0);
        ask("ready"); SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT); read_line(NULL);
        ask("cont"); SetConsoleMode(in, 0); SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT); read_line(NULL);
    } else if (!strcmp(what, "query")) {       /* typed while the first output asks the terminal for the cursor position */
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        say("go\n", "");
        read_line(NULL);
    } else if (!strcmp(what, "look")) {        /* typed ahead, then a look at the input or another mode: the read shows it once */
        for (int i = 0; i < 3; i++) {          /* typed at the terminal's own echo; raw; without echo (sweep158 echo.typed_ahead.echo_off_while_typing.echo_on_while_reading) */
            SetConsoleMode(in, i == 0 ? LINE | ENABLE_ECHO_INPUT : i == 1 ? 0 : LINE);
            FlushConsoleInputBuffer(in);       /* (the key-up of Enter) */
            ask("line");
            typed();
            if (i) SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
            if (i < 2) CHECK(WaitForSingleObject(in, 0) == WAIT_OBJECT_0 && PeekConsoleInputW(in, rec, 16, &n) && n >= 5 && rec[0].Event.KeyEvent.uChar.UnicodeChar == L'a');
            read_line(NULL);
        }
    } else if (!strcmp(what, "after")) {       /* typed after a look or a wait: Backspace, and Ctrl+D, which is a character (sweep165 console.line_read.*) */
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        for (int i = 0; i < 2; i++) {
            ask("abx");
            typed();
            CHECK(WaitForSingleObject(in, 0) == WAIT_OBJECT_0);
            if (i) CHECK(PeekConsoleInputW(in, rec, 16, &n) && n >= 3 && rec[0].Event.KeyEvent.uChar.UnicodeChar == L'a');
            ask("fix");                        /* (typed in the read) */
            read_line(NULL);
            FlushConsoleInputBuffer(in);       /* (the key-up of Enter) */
            look();
            ask(i ? "eot_wait" : "eot");       /* typed in the wait, or before it */
            if (!i) typed();
            CHECK(WaitForSingleObject(in, 3000) == WAIT_OBJECT_0);
            CHECK(ReadFile(in, b, 60, &n, NULL) && n == 3 && !memcmp(b, "\4\r\n", 3));
            FlushConsoleInputBuffer(in);
        }
        for (int i = 0; i < 4; i++) {          /* before a read, and while it waits; ReadConsoleW and A */
            ask(i % 2 ? "ctrl_d" : "eot");
            if (!(i % 2)) typed();
            const BOOL ok = i / 2 ? ReadConsoleA(in, wb, 60, &n, NULL) : ReadConsoleW(in, wb, 60, &n, NULL);
            const DWORD want = i % 2 ? 7 : 3;   /* ab ^D cd; a ^D Backspace is gone */
            CHECK(ok && n == want && !memcmp(wb, i / 2 ? (const void *)(i % 2 ? "ab\4cd\r\n" : "\4\r\n") : i % 2 ? L"ab\4cd\r\n" : L"\4\r\n", want * (i / 2 ? 1 : 2)));
            FlushConsoleInputBuffer(in);
        }
        CONSOLE_READCONSOLE_CONTROL c = { sizeof c, 0, 1u << 4, 0 };
        ask("wake");
        CHECK(ReadConsoleW(in, wb, 60, &n, &c) && n == 3 && !memcmp(wb, L"ab\4", 6));   /* at once, without Enter */
    } else if (!strcmp(what, "idle")) {        /* looks at the input or waits for it, and reads nothing, or (d, t) one line before that. m: a mode for keys, and back */
        if (arg[1] == 'm') SetConsoleMode(in, P);
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        if (arg[1] == 'd' || arg[1] == 't') { read_line("line"); FlushConsoleInputBuffer(in); }
        const char *name = *arg == 's' && arg[1] != 'd' ? "yes" : "ready";
        say("go\n", "");                      /* (the first output asks the terminal for the cursor position, 200 ms without an answer) */
        if (arg[1] == 'l') { look(); ask(name); if (*arg == 'p') sign("go"); else if (*arg == 's') typed(); else Sleep(3000); }
        else if (*arg == 'p') {                /* the wait goes on until the pager has saved the terminal's mode */
            const HANDLE h[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), in };
            ask_later(name);
            CloseHandle(CreateThread(NULL, 0, sign_event, h[0], 0, NULL));
            CHECK(WaitForMultipleObjects(2, h, FALSE, 20000) == WAIT_OBJECT_0);
        }
        else { ask_later(name); WaitForSingleObject(in, *arg == 's' ? 5000 : 3000); Sleep(200); }
    } else if (!strcmp(what, "left")) {        /* ends before its child, which does that */
        start(*arg == 'l' ? "jobs idle cl" : "jobs idle cw");
        sign("go");                            /* the child is ready */
        if (*arg == 'f') FreeConsole();        /* (bug: only the end of the process counted) */
    } else if (!strcmp(what, "busy")) {        /* looks at the input all the time, as games and tools do it */
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        say("go\n", "");
        ask("ready");
        for (const DWORD t0 = GetTickCount(); GetTickCount() - t0 < 1000;) look();
        const HANDLE f = CreateFileA("Z:\\proc\\thread-self\\schedstat", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        for (int i = 0; i < 20; i++) {         /* how long a look takes at most has the terminal another mode; none after it */
            LARGE_INTEGER t[2], hz;
            QueryPerformanceFrequency(&hz);
            Sleep(11);                         /* (it changes the mode every 10 ms) */
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            const ULONGLONG q = queued(f);
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            QueryPerformanceCounter(&t[0]);
            look();
            QueryPerformanceCounter(&t[1]);
            const ULONGLONG q2 = queued(f);
            CHECK(~q && ~q2 && q2 >= q);
            const int others = (int)((q2 - q) / 1000);   /* (another program had the CPU) */
            if (i % 2) look();
            sprintf(b, "%d %d us", i, (int)((t[1].QuadPart - t[0].QuadPart) * 1000000 / hz.QuadPart) - others);
            say("[%s]\n", b);
            sprintf(b, "k%d", i);
            sign(b);
        }
    } else if (!strcmp(what, "keys")) {        /* waits, then reads the key. The wait is its first call, or comes after a line, or after what arg says */
        BOOL wait = TRUE;
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        if (!strcmp(arg, "text") || !strcmp(arg, "line")) { read_line("line"); FlushConsoleInputBuffer(in); }
        say("go\n", "");
        if (!strcmp(arg, "text") || !strcmp(arg, "look")) CHECK(GetNumberOfConsoleInputEvents(in, &n) && !n);
        if (!strcmp(arg, "peek")) CHECK(PeekConsoleInputW(in, rec, 1, &n) && !n);
        if (!strcmp(arg, "kbhit")) CHECK(!_kbhit());
        if (!strcmp(arg, "mode")) CHECK(SetConsoleMode(in, P));
        if (!strcmp(arg, "read")) wait = FALSE;
        if (!strcmp(arg, "getch")) { m = (DWORD)_getch(); sprintf(b, "[%lx:%lx]", m, m); say("%s\n", b); }
        for (WCHAR c = 0; c != 'q' && (!wait || WaitForSingleObject(in, 5000) == WAIT_OBJECT_0) && ReadConsoleInputW(in, rec, 16, &n); wait = TRUE)
            for (DWORD i = 0; i < n; i++) {
                const KEY_EVENT_RECORD *k = &rec[i].Event.KeyEvent;
                if (rec[i].EventType != KEY_EVENT || !k->bKeyDown) continue;
                c = k->uChar.UnicodeChar;
                sprintf(b, "[%x:%x]", k->wVirtualKeyCode, c);
                say("%s\n", b);
            }
    } else if (!strcmp(what, "reattach")) {    /* the first process leaves the console and comes back: it sees an unfinished line again */
        HANDLE child = start("jobs idle cw");
        DWORD pids[4];
        const DWORD t0 = GetTickCount();
        while (GetConsoleProcessList(pids, 4) < 2 && GetTickCount() - t0 < 5000) Sleep(10);
        CHECK(FreeConsole());
        while (!AttachConsole(GetProcessId(child)) && GetTickCount() - t0 < 5000) Sleep(10);
        in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT));
        CHECK(WaitForSingleObject(in, 2000) == WAIT_OBJECT_0);
        FlushConsoleInputBuffer(in);
        CHECK(TerminateProcess(child, 0) && WaitForSingleObject(child, 5000) == WAIT_OBJECT_0);
    } else if (!strcmp(what, "end")) {
        end(arg);
    } else if (!strcmp(what, "debug")) {       /* the debugger's end is that of the program */
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DEBUG_EVENT ev; char me[MAX_PATH], line[MAX_PATH + 60];
        GetModuleFileNameA(NULL, me, MAX_PATH);
        sprintf(line, "\"%s\" jobs end not", me);
        CHECK(CreateProcessA(NULL, line, NULL, NULL, TRUE, DEBUG_PROCESS, NULL, NULL, &si, &pi));
        for (const DWORD t0 = GetTickCount(); !have("stop") && GetTickCount() - t0 < 20000;)
            if (WaitForDebugEvent(&ev, 100)) ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    } else if (!strcmp(what, "role")) {        /* an inherited standard input is one, in a child and in its child */
        if (*arg != '2') { HANDLE h = start(*arg ? "jobs role 2" : "jobs role 1"); WaitForSingleObject(h, 20000); GetExitCodeProcess(h, &m); return (int)m; }
        CHECK(GetFileType(in) == FILE_TYPE_CHAR && GetConsoleMode(in, &m) && (m & LINE) == LINE);
        CHECK(SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT) && GetNumberOfConsoleInputEvents(in, &n) && n == 0);
        CHECK(WaitForSingleObject(in, 0) == WAIT_TIMEOUT);
        ask("line"); CHECK(ReadConsoleA(in, b, 60, &n, NULL) && n == 6 && !memcmp(b, "abcd\r\n", 6));
        ask("line"); CHECK(ReadConsoleW(in, wb, 60, &n, NULL) && n == 6 && !memcmp(wb, L"abcd\r\n", 12));
        ask("line"); CHECK(ReadFile(in, b, 60, &n, NULL) && n == 6 && !memcmp(b, "abcd\r\n", 6));
        ask("key"); CHECK(WaitForSingleObject(in, 5000) == WAIT_OBJECT_0 && PeekConsoleInputW(in, rec, 16, &n) && n == 2);
        CHECK(ReadConsoleInputW(in, rec, 16, &n) && n == 2 && rec[0].Event.KeyEvent.uChar.UnicodeChar == L'k');
        CHECK(SetConsoleOutputCP(437) && WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "[\x82]\n", 4, &n, NULL));   /* e acute, as the parent's */
    } else if (!strcmp(what, "lines")) {       /* the child of "watch" */
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        for (int i = 0; i < 12; i++) read_line(i % 4 ? NULL : "lines");
    } else if (!strcmp(what, "watch")) {       /* waits for its child and the console's input; that is the child's */
        HANDLE h[2] = { start("jobs lines"), in };
        while ((n = WaitForMultipleObjects(2, h, FALSE, 20000)) == WAIT_OBJECT_0 + 1) Sleep(5);
        CHECK(n == WAIT_OBJECT_0);
    } else if (!strcmp(what, "leave")) {       /* ends while its child reads; it waited in raw mode when that began */
        HANDLE h[2] = { start("jobs read secret"), in };
        CHECK(WaitForMultipleObjects(2, h, FALSE, 700) == WAIT_TIMEOUT);
        say("@left\n", "");
    } else if (!strcmp(what, "gone")) {        /* ends before its child begins to read: the shell has the terminal then */
        sprintf(b, "jobs goner %s", arg);
        start(b);
        SetConsoleMode(in, LINE);
        sign("end");
    } else if (!strcmp(what, "goner")) {
        ask("ready");
        sign("read");
        SetConsoleMode(in, LINE);
        ask("reading");
        if (*arg == 'g') _getch();
        else if (*arg == 'w') WaitForSingleObject(in, 20000);
        else read_line(NULL);
    } else if (!strcmp(what, "echo")) {        /* a line read shows its text while the first output asks for the cursor position, or as the first output */
        SetConsoleMode(in, LINE | ENABLE_ECHO_INPUT);
        HANDLE t = *arg ? CreateThread(NULL, 0, typed_line, NULL, 0, NULL) : NULL;
        if (t) { say("go\n", ""); CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); }
        else { type(L"ab\r"); read_line(NULL); }
        read_line(NULL);
    } else if (!strcmp(what, "flush")) {       /* the terminal's late answer is thrown away: the next one is the program's */
        SetConsoleMode(in, 0);
        ask("late");
        typed();
        CHECK(FlushConsoleInputBuffer(in));
        SetConsoleMode(in, 0x200 /* ENABLE_VIRTUAL_TERMINAL_INPUT */);
        ask("own");
        for (m = 0; m < 20 && (!m || wb[m - 1] != 'R') && WaitForSingleObject(in, 3000) == WAIT_OBJECT_0; m += n) if (!ReadConsoleW(in, wb + m, 1, &n, NULL)) break;
        for (n = 0; n < m; n++) b[n] = wb[n] == 0x1B ? '^' : (char)wb[n];
        b[m] = 0;
        say("<%s>\n", b);
    } else if (!strcmp(what, "write")) {       /* two processes write lines at once */
        HANDLE h[2] = { start("jobs writer a"), start("jobs writer b") };
        CHECK(WaitForMultipleObjects(2, h, TRUE, 20000) <= 1);
    } else if (!strcmp(what, "writer")) {
        memset(b, *arg, 60); b[60] = '\n'; b[0] = '['; b[59] = ']';
        for (int i = 0; i < 150; i++) CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, 61, &n, NULL) && n == 61);
    } else return 99;
    fflush(stdout);
    return fails != 0;
}

/* ---- times ---- */
static double now(void) { LARGE_INTEGER t, f; QueryPerformanceCounter(&t); QueryPerformanceFrequency(&f); return (double)t.QuadPart * 1e9 / (double)f.QuadPart; }
static const char *only;   /* bench NAME: that line alone, for perf stat -e instructions:u */
#define BENCH(name, count, stmt) do { if (only && strcmp(only, name)) break; double t0 = now(); for (int i_ = 0; i_ < (count); i_++) { stmt; } printf("%-34s %8.0f ns\n", name, (now() - t0) / (count)); } while (0)
static int bench(void)
{
    HANDLE b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL), pr, pw, ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    static WCHAR w4[4096]; static char a4[4096]; static INPUT_RECORD r[1000], back[1000];
    DWORD n;
    for (int i = 0; i < 4096; i++) { w4[i] = i % 80 == 79 ? '\n' : 'x'; a4[i] = (char)w4[i]; }
    for (int i = 0; i < 1000; i++) { r[i].EventType = KEY_EVENT; r[i].Event.KeyEvent.bKeyDown = TRUE; r[i].Event.KeyEvent.wRepeatCount = 1; r[i].Event.KeyEvent.uChar.UnicodeChar = L'a'; }
    CreatePipe(&pr, &pw, NULL, 65536);
    for (int round = 0; round < 2; round++) {   /* the first one warms up */
        if (round) printf("--\n");
        BENCH("WriteConsoleW 1", 20000, WriteConsoleW(b, L"x", 1, &n, NULL));
        BENCH("WriteConsoleW 4096", 300, WriteConsoleW(b, w4, 4096, &n, NULL));
        BENCH("WriteFile console 1", 20000, WriteFile(b, "x", 1, &n, NULL));
        BENCH("WriteFile console 4096", 300, WriteFile(b, a4, 4096, &n, NULL));
        BENCH("WriteFile+ReadFile pipe 1", 20000, WriteFile(pw, "x", 1, &n, NULL); ReadFile(pr, a4, 1, &n, NULL));
        BENCH("WriteFile+ReadFile pipe 4096", 5000, WriteFile(pw, a4, 4096, &n, NULL); ReadFile(pr, a4, 4096, &n, NULL));
        FlushConsoleInputBuffer(in);
        for (int i = 0; i < 20; i++) WriteConsoleInputW(in, r, 1000, &n);
        BENCH("PeekConsoleInputW 1, full queue", 20000, PeekConsoleInputW(in, back, 1, &n));
        BENCH("ReadConsoleInputW 1, full queue", 10000, ReadConsoleInputW(in, back, 1, &n));
        BENCH("ReadConsoleInputW 1000", 10, ReadConsoleInputW(in, back, 1000, &n));
        SetConsoleMode(in, 0);
        BENCH("WriteConsoleInputW+ReadFile 1", 10000, WriteConsoleInputW(in, r, 1, &n); ReadFile(in, a4, 1, &n, NULL));
        FlushConsoleInputBuffer(in);
        for (int mode = 1; mode >= 0; mode--) {   /* nothing typed; on a terminal: console_pty_1440.py TITANIA EXE bench NAME */
            SetConsoleMode(in, mode ? LINE | ENABLE_ECHO_INPUT : 0);
            BENCH(mode ? "PeekConsoleInputW line" : "PeekConsoleInputW raw", 5000, PeekConsoleInputW(in, back, 1, &n));
            BENCH(mode ? "Events line" : "Events raw", 5000, GetNumberOfConsoleInputEvents(in, &n));
            BENCH(mode ? "WaitForSingleObject input line" : "WaitForSingleObject input raw", 5000, WaitForSingleObject(in, 0));
        }
        BENCH("WaitForSingleObject event", 100000, WaitForSingleObject(ev, 0));
        BENCH("WaitForSingleObject process", 100000, WaitForSingleObject(GetCurrentProcess(), 0));
        BENCH("WaitForSingleObject pipe", 100000, WaitForSingleObject(pr, 0));
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "tty")) { in = GetStdHandle(STD_INPUT_HANDLE); return test_tty(); }
    if (argc > 2 && !strcmp(argv[1], "jobs")) { in = GetStdHandle(STD_INPUT_HANDLE); return jobs(argv[2], argc > 3 ? argv[3] : ""); }
    in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE);
    if (in == INVALID_HANDLE_VALUE) return 1;
    if (argc > 1 && !strcmp(argv[1], "bench")) { only = argc > 2 ? argv[2] : NULL; return bench(); }
    if (argc > 1 && !strcmp(argv[1], "reads")) goto reads;   /* (two entries of run_tests.sh, each a few seconds; without an argument both) */
    test_pointers();
    test_ansi_records();
    test_ansi_932();
    test_echo_ahead();
    test_conio();
    test_split_writes();
    test_waits();
    test_cancel();
    if (argc < 2) reads: test_reads();
    if (!fails) printf("TEST_CONSOLE_INPUT_1440 OK\n");
    return fails != 0;
}
