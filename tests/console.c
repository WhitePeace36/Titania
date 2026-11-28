/* Console input events (src/console_input.cpp). Without a terminal: the failure cases. "tty" (run under
 * script(1), which types "aB<Up><F5><Enter>" into the pseudo-terminal): key events from terminal bytes,
 * WriteConsoleInput, Peek/Read/Flush and ReadConsoleW on injected keys. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static INPUT_RECORD key(WORD vk, WCHAR ch, BOOL down)
{
    INPUT_RECORD r; memset(&r, 0, sizeof r);
    r.EventType = KEY_EVENT;
    r.Event.KeyEvent.bKeyDown = down; r.Event.KeyEvent.wRepeatCount = 1; r.Event.KeyEvent.wVirtualKeyCode = vk; r.Event.KeyEvent.uChar.UnicodeChar = ch;
    return r;
}

int main(int argc, char **argv)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    INPUT_RECORD rec[32]; DWORD n = 0;
    if (argc < 2 || strcmp(argv[1], "tty")) {
        /* stdin is not a terminal here: no console input buffer */
        SetLastError(0);
        CHECK(!ReadConsoleInputW(in, rec, 4, &n) && GetLastError() == ERROR_INVALID_HANDLE && n == 0);
        SetLastError(0);
        CHECK(!PeekConsoleInputA(in, rec, 4, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!GetNumberOfConsoleInputEvents(in, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        INPUT_RECORD k = key('A', 'a', TRUE);
        SetLastError(0);
        CHECK(!WriteConsoleInputW(in, &k, 1, &n) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!FlushConsoleInputBuffer((HANDLE)(ULONG_PTR)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
        if (!fails) printf("CONSOLE OK\n");
        return fails;
    }

    /* ---- errors on a real console ---- */
    SetLastError(0);
    CHECK(!ReadConsoleInputW(out, rec, 4, &n) && GetLastError() == ERROR_INVALID_HANDLE);     /* an output handle */
    SetLastError(0);
    CHECK(!ReadConsoleInputW(in, NULL, 4, &n) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ReadConsoleInputW(in, rec, 0, &n) && n == 0);

    /* ---- keys typed into the terminal: a, B (Shift), Up (enhanced), F5, Enter ---- */
    WORD want_vk[] = { 'A', 'B', VK_UP, VK_F5, VK_RETURN };
    int seen = 0;
    DWORD t0 = GetTickCount();
    while (seen < 5 && GetTickCount() - t0 < 15000) {
        DWORD avail = 0;
        CHECK(GetNumberOfConsoleInputEvents(in, &avail));
        if (!avail) { Sleep(20); continue; }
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
    SetLastError(0);
    CHECK(!WriteConsoleInputW(in, NULL, 1, &n) && GetLastError() == ERROR_INVALID_PARAMETER);

    if (!fails) printf("CONSOLE OK\n");
    return fails;
}
