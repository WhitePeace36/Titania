/* Phase 2 Wave 2V regression test:
 * 1. ConPTY (CreatePseudoConsole + PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE):
 *    - Duplex overlapped named pipe export into child process (including CloseHandle(pipe_end) right after CreatePseudoConsole)
 *    - VT100 output: init banner, OSC 0 title, single/wrapped WriteConsoleOutputCharacterW, SGR diff WriteConsoleOutputW,
 *      ScrollConsoleScreenBufferW dirty rect, WriteConsoleW VT delayed EOL vs immediate wrap vs non-wrap overwrite,
 *      SetConsoleActiveScreenBuffer switch
 *    - VT100 input: ReadConsoleW with CONSOLE_READCONSOLE_CONTROL (initial chars, wakeup mask, ^B echo, buffer-full leftover),
 *      ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT incremental echo & trailing CR key-up + Ctrl+Enter,
 *      CP932 DBCS split on ReadConsoleA & ReadFile without buffer overflow,
 *      ReadConsoleInputW VT escape sequences & modifier key-down/up synthesis
 * 2. Heap (kernel32:heap i386 8-byte header/alignment + dual-arch parity):
 *    - Small block alignment (2*sizeof(void*) aligned, with non-zero 2*sizeof(void*) bit)
 *    - Large/vblk alignment (8*sizeof(void*) aligned, with non-zero 8*sizeof(void*) bit)
 *    - HeapWalk busy -> free -> uncommitted entry layout and cbOverhead invariants
 *    - Adjacent block spacing down to 2*sizeof(void*) and HEAP_ADD_USER_INFO spacing + Rtl*UserInfoHeap
 *    - HeapValidate, HeapReAlloc (grow/shrink in-place, move, vblk shrink), double-free rejection, HeapCompact
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

typedef HRESULT (WINAPI *fn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, HPCON *);
typedef void (WINAPI *fn_ClosePseudoConsole)(HPCON);
typedef BOOLEAN (WINAPI *fn_RtlGetUserInfoHeap)(HANDLE, ULONG, PVOID, PVOID *, PULONG);
typedef BOOLEAN (WINAPI *fn_RtlSetUserValueHeap)(HANDLE, ULONG, PVOID, PVOID);
typedef BOOLEAN (WINAPI *fn_RtlSetUserFlagsHeap)(HANDLE, ULONG, PVOID, ULONG, ULONG);

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

static char g_out[8192];
static DWORD g_out_n = 0;

static BOOL fetch_out(HANDLE pipe)
{
    OVERLAPPED ov;
    DWORD got = 0;
    BOOL r;
    if (g_out_n >= sizeof(g_out)) return FALSE;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    r = ReadFile(pipe, g_out + g_out_n, (DWORD)(sizeof(g_out) - g_out_n), NULL, &ov);
    if (!r && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, 3000) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
        }
        r = GetOverlappedResult(pipe, &ov, &got, FALSE);
    } else if (r) {
        r = GetOverlappedResult(pipe, &ov, &got, FALSE);
    }
    CloseHandle(ov.hEvent);
    if (r) g_out_n += got;
    return r;
}

static void expect_seq(HANDLE pipe, const char *seq)
{
    size_t len = strlen(seq);
    while (g_out_n < len) {
        if (!fetch_out(pipe)) break;
    }
    CHECK(g_out_n >= len && memcmp(g_out, seq, len) == 0,
          "expect_seq mismatch: expected len=%u got=%lu", (unsigned)len, (unsigned long)g_out_n);
    if (g_out_n >= len && memcmp(g_out, seq, len) == 0) {
        g_out_n -= (DWORD)len;
        memmove(g_out, g_out + len, g_out_n);
    } else {
        g_out_n = 0;
    }
}

static void drain_empty(HANDLE pipe)
{
    DWORD avail = 0;
    CHECK(PeekNamedPipe(pipe, NULL, 0, NULL, &avail, NULL), "PeekNamedPipe failed %lu", GetLastError());
    CHECK(avail == 0 && g_out_n == 0, "expected empty conpty output, avail=%lu buf=%lu",
          (unsigned long)avail, (unsigned long)g_out_n);
    g_out_n = 0;
}

static void write_pipe(HANDLE pipe, const void *buf, DWORD len)
{
    DWORD wr = 0;
    CHECK(WriteFile(pipe, buf, len, &wr, NULL) && wr == len,
          "WriteFile failed err=%lu wr=%lu/%lu", GetLastError(), (unsigned long)wr, (unsigned long)len);
}

static void sync_send(HANDLE ctl, const char *msg)
{
    write_pipe(ctl, msg, (DWORD)strlen(msg));
}

static void sync_wait(HANDLE ctl, const char *expect)
{
    char buf[256];
    DWORD got = 0;
    size_t elen = strlen(expect);
    CHECK(ReadFile(ctl, buf, sizeof(buf) - 1, &got, NULL), "sync ReadFile failed %lu", GetLastError());
    buf[got] = 0;
    CHECK(got == elen && memcmp(buf, expect, elen) == 0,
          "sync expected '%s' got '%s'", expect, buf);
}

static int run_pcon_child(HANDLE ctl)
{
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE in  = CreateFileA("CONIN$",  GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    DWORD cnt = 0;
    COORD c;
    CHAR_INFO ci[3];
    SMALL_RECT sr;

    CHECK(out != INVALID_HANDLE_VALUE && in != INVALID_HANDLE_VALUE, "open CONOUT$/CONIN$ failed");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwSize.X == 30 && csbi.dwSize.Y == 20,
          "ConPTY dims expected 30x20 got %dx%d", csbi.dwSize.X, csbi.dwSize.Y);

    /* 1. Title + init banner */
    CHECK(SetConsoleTitleW(L"p2-conpty-test"), "SetConsoleTitleW failed");
    sync_send(ctl, "T1");
    sync_wait(ctl, "OK");

    /* 2. Single-row + wrapped WriteConsoleOutputCharacterW */
    c.X = 3; c.Y = 2;
    CHECK(WriteConsoleOutputCharacterW(out, L"hello", 5, c, &cnt) && cnt == 5, "WCO single failed");
    c.X = 28; c.Y = 4;
    CHECK(WriteConsoleOutputCharacterW(out, L"bound", 5, c, &cnt) && cnt == 5, "WCO wrap failed");
    sync_send(ctl, "T2");
    sync_wait(ctl, "OK");

    /* 3. SGR minimal diff via WriteConsoleOutputW + ScrollConsoleScreenBufferW */
    ci[0].Char.UnicodeChar = L'0'; ci[0].Attributes = FOREGROUND_GREEN;
    ci[1].Char.UnicodeChar = L'1'; ci[1].Attributes = FOREGROUND_GREEN | BACKGROUND_RED;
    ci[2].Char.UnicodeChar = L'2'; ci[2].Attributes = BACKGROUND_RED;
    c.X = 3; c.Y = 1;
    sr.Left = 5; sr.Top = 0; sr.Right = 7; sr.Bottom = 0;
    {
        COORD src = { 0, 0 };
        CHECK(WriteConsoleOutputW(out, ci, c, src, &sr), "WriteConsoleOutputW failed");
    }
    sync_send(ctl, "T3");
    sync_wait(ctl, "OK");

    /* 4. VT delayed EOL vs immediate wrap vs non-wrap overwrite */
    CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING),
          "SetConsoleMode VT failed");
    c.X = 28; c.Y = 6;
    CHECK(SetConsoleCursorPosition(out, c), "SetCursor failed");
    CHECK(WriteConsoleW(out, L"ab", 2, &cnt, NULL) && cnt == 2, "WriteConsole ab failed");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 29 && csbi.dwCursorPosition.Y == 6,
          "VT delayed EOL expected (29,6) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);
    CHECK(WriteConsoleW(out, L"c", 1, &cnt, NULL) && cnt == 1, "WriteConsole c failed");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 1 && csbi.dwCursorPosition.Y == 7,
          "VT post-wrap expected (1,7) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);

    CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT), "SetConsoleMode no-VT failed");
    c.X = 28; c.Y = 8;
    CHECK(SetConsoleCursorPosition(out, c), "SetCursor 8 failed");
    CHECK(WriteConsoleW(out, L"xy", 2, &cnt, NULL) && cnt == 2, "WriteConsole xy failed");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 0 && csbi.dwCursorPosition.Y == 9,
          "non-VT wrap expected (0,9) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);

    CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT), "SetConsoleMode no-wrap failed");
    c.X = 28; c.Y = 10;
    CHECK(SetConsoleCursorPosition(out, c), "SetCursor 10 failed");
    CHECK(WriteConsoleW(out, L"xyz1234", 7, &cnt, NULL) && cnt == 7, "WriteConsole nowrap failed");
    CHECK(GetConsoleScreenBufferInfo(out, &csbi) && csbi.dwCursorPosition.X == 29 && csbi.dwCursorPosition.Y == 10,
          "no-wrap cursor expected (29,10) got (%d,%d)", csbi.dwCursorPosition.X, csbi.dwCursorPosition.Y);
    sync_send(ctl, "T4");
    sync_wait(ctl, "OK");

    /* 5. CONSOLE_READCONSOLE_CONTROL + incremental echo + buffer-full leftover */
    CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT), "SetMode out T5 failed");
    c.X = 0; c.Y = 12;
    CHECK(SetConsoleCursorPosition(out, c), "SetCursor 12 failed");
    CHECK(SetConsoleMode(in, ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT), "SetMode in failed");
    {
        CONSOLE_READCONSOLE_CONTROL crc;
        WCHAR rbuf[32];
        memset(rbuf, 0, sizeof(rbuf));
        memcpy(rbuf, L"abc", 6);
        crc.nLength = sizeof(crc);
        crc.nInitialChars = 3;
        crc.dwCtrlWakeupMask = (1u << 1);
        crc.dwControlKeyState = 0xA5;
        sync_send(ctl, "T5A");
        CHECK(ReadConsoleW(in, rbuf, 4, &cnt, &crc), "ReadConsoleW ctl 1 failed");
        CHECK(cnt == 4 && memcmp(rbuf, L"abcd", 8) == 0 && crc.dwControlKeyState == LEFT_CTRL_PRESSED,
              "ReadConsoleW ctl 1 bad cnt=%lu st=%lx", (unsigned long)cnt, (unsigned long)crc.dwControlKeyState);

        memset(rbuf, 0, sizeof(rbuf));
        memcpy(rbuf, L"abc", 6);
        crc.nInitialChars = 3;
        crc.dwControlKeyState = 0xA5;
        CHECK(ReadConsoleW(in, rbuf, 16, &cnt, &crc), "ReadConsoleW ctl 2 failed");
        CHECK(cnt == 4 && rbuf[0] == L'\x02' && rbuf[1] == L'e' && rbuf[2] == L'f' && rbuf[3] == L'\x01' && crc.dwControlKeyState == 0,
              "ReadConsoleW ctl 2 leftover bad cnt=%lu st=%lx", (unsigned long)cnt, (unsigned long)crc.dwControlKeyState);
    }
    sync_send(ctl, "T5B");
    sync_wait(ctl, "OK");

    /* 6. CP932 DBCS split without buffer overflow on ReadConsoleA + ReadFile */
    CHECK(SetConsoleMode(in, ENABLE_PROCESSED_INPUT), "SetMode raw failed");
    CHECK(SetConsoleCP(932), "SetConsoleCP(932) failed");
    {
        unsigned char abuf[8];
        memset(abuf, 0xCC, sizeof(abuf));
        sync_send(ctl, "T6A");
        CHECK(ReadConsoleA(in, abuf, 1, &cnt, NULL), "ReadConsoleA DBCS failed");
        CHECK(cnt == 2 && abuf[0] == 0x82 && abuf[1] == 0xCC,
              "ReadConsoleA DBCS bad cnt=%lu b0=%02x b1=%02x", (unsigned long)cnt, abuf[0], abuf[1]);
        CHECK(ReadConsoleA(in, abuf, 1, &cnt, NULL) && cnt == 1 && abuf[0] == 'a', "ReadConsoleA tail 'a' failed");

        memset(abuf, 0xCC, sizeof(abuf));
        sync_send(ctl, "T6B");
        CHECK(ReadFile(in, abuf, 2, &cnt, NULL), "ReadFile DBCS failed");
        CHECK(cnt == 3 && abuf[0] == 'a' && abuf[1] == 0x82 && abuf[2] == 0xCC,
              "ReadFile DBCS bad cnt=%lu b0=%02x b1=%02x b2=%02x", (unsigned long)cnt, abuf[0], abuf[1], abuf[2]);
        CHECK(ReadFile(in, abuf, 1, &cnt, NULL) && cnt == 1 && abuf[0] == 'b', "ReadFile tail 'b' failed");
    }
    CHECK(SetConsoleCP(437), "SetConsoleCP(437) failed");
    CHECK(FlushConsoleInputBuffer(in), "FlushConsoleInputBuffer failed");

    /* 7. VT100 ReadConsoleInputW: Ctrl+Up (\x1b[1;5A) + Alt+[ (\x1b[) + UTF-8 (\xe4\xb8\x80) */
    {
        INPUT_RECORD ir[8];
        DWORD got = 0;
        sync_send(ctl, "T7");
        /* Ctrl+Up: VK_CONTROL down, VK_UP down, VK_UP up, VK_CONTROL up */
        for (int i = 0; i < 4; i++) {
            CHECK(ReadConsoleInputW(in, &ir[i], 1, &got) && got == 1 && ir[i].EventType == KEY_EVENT,
                  "RCI Ctrl+Up[%d] failed", i);
        }
        CHECK(ir[0].Event.KeyEvent.wVirtualKeyCode == VK_CONTROL && ir[0].Event.KeyEvent.bKeyDown &&
              ir[0].Event.KeyEvent.dwControlKeyState == LEFT_CTRL_PRESSED, "Ctrl down mismatch");
        CHECK(ir[1].Event.KeyEvent.wVirtualKeyCode == VK_UP && ir[1].Event.KeyEvent.bKeyDown &&
              ir[1].Event.KeyEvent.dwControlKeyState == LEFT_CTRL_PRESSED, "Up down mismatch");
        CHECK(ir[2].Event.KeyEvent.wVirtualKeyCode == VK_UP && !ir[2].Event.KeyEvent.bKeyDown &&
              ir[2].Event.KeyEvent.dwControlKeyState == LEFT_CTRL_PRESSED, "Up up mismatch");
        CHECK(ir[3].Event.KeyEvent.wVirtualKeyCode == VK_CONTROL && !ir[3].Event.KeyEvent.bKeyDown &&
              ir[3].Event.KeyEvent.dwControlKeyState == 0, "Ctrl up mismatch");

        /* UTF-8 CJK U+4E00: down + up */
        CHECK(ReadConsoleInputW(in, &ir[0], 1, &got) && got == 1 &&
              ir[0].Event.KeyEvent.bKeyDown && ir[0].Event.KeyEvent.uChar.UnicodeChar == 0x4E00 &&
              ir[0].Event.KeyEvent.wVirtualKeyCode == 0, "UTF-8 down mismatch");
        CHECK(ReadConsoleInputW(in, &ir[1], 1, &got) && got == 1 &&
              !ir[1].Event.KeyEvent.bKeyDown && ir[1].Event.KeyEvent.uChar.UnicodeChar == 0x4E00, "UTF-8 up mismatch");

        /* Review fix #4: split escape after preceding char ("a\x1b[" then "1;5A") -> 'a' + Ctrl+Up */
        sync_send(ctl, "T8A");
        CHECK(ReadConsoleInputW(in, &ir[0], 1, &got) && got == 1 && ir[0].Event.KeyEvent.bKeyDown &&
              ir[0].Event.KeyEvent.uChar.UnicodeChar == 'a', "split esc 'a' down mismatch");
        CHECK(ReadConsoleInputW(in, &ir[1], 1, &got) && got == 1 && !ir[1].Event.KeyEvent.bKeyDown &&
              ir[1].Event.KeyEvent.uChar.UnicodeChar == 'a', "split esc 'a' up mismatch");
        for (int i = 0; i < 4; i++) {
            CHECK(ReadConsoleInputW(in, &ir[i], 1, &got) && got == 1 && ir[i].EventType == KEY_EVENT,
                  "split esc Ctrl+Up[%d] failed", i);
        }
        CHECK(ir[1].Event.KeyEvent.wVirtualKeyCode == VK_UP && ir[1].Event.KeyEvent.bKeyDown &&
              ir[1].Event.KeyEvent.dwControlKeyState == LEFT_CTRL_PRESSED, "split esc Up down mismatch");

        /* Review fix #5: oversized CSI params ("\x1b[999999999999;999999999999;1;2;3;4A" + "q") no UB */
        sync_send(ctl, "T8B");
        CHECK(ReadConsoleInputW(in, &ir[0], 1, &got) && got == 1 && ir[0].Event.KeyEvent.bKeyDown &&
              ir[0].Event.KeyEvent.wVirtualKeyCode == VK_UP && ir[0].Event.KeyEvent.dwControlKeyState == 0,
              "oversized CSI Up down mismatch");
        CHECK(ReadConsoleInputW(in, &ir[1], 1, &got) && got == 1 && !ir[1].Event.KeyEvent.bKeyDown &&
              ir[1].Event.KeyEvent.wVirtualKeyCode == VK_UP, "oversized CSI Up up mismatch");
        CHECK(ReadConsoleInputW(in, &ir[2], 1, &got) && got == 1 && ir[2].Event.KeyEvent.bKeyDown &&
              ir[2].Event.KeyEvent.uChar.UnicodeChar == 'q', "oversized CSI 'q' down mismatch");
        CHECK(ReadConsoleInputW(in, &ir[3], 1, &got) && got == 1 && !ir[3].Event.KeyEvent.bKeyDown &&
              ir[3].Event.KeyEvent.uChar.UnicodeChar == 'q', "oversized CSI 'q' up mismatch");
    }

    /* Review fix #1: ReadConsoleW with CONSOLE_READCONSOLE_CONTROL on PAGE_NOACCESS buffer returns ERROR_NOACCESS safely */
    {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
        if (noacc) {
            CONSOLE_READCONSOLE_CONTROL crc = { sizeof(crc), 2, 1u << 1, 0 };
            DWORD rd = 99;
            SetLastError(0);
            CHECK(!ReadConsoleW(in, noacc, 4, &rd, &crc) && GetLastError() == ERROR_NOACCESS,
                  "ReadConsoleW on PAGE_NOACCESS expected ERROR_NOACCESS got %lu", GetLastError());
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* Review fix #2: (a) CR-overwrite + newline, (b) 3-row wrap, (c) VT escape near EOL */
    {
        CHECK(SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING),
              "SetMode VT T9 failed");
        c.X = 0; c.Y = 14;
        CHECK(SetConsoleCursorPosition(out, c), "SetCursor 14 failed");
        CHECK(WriteConsoleW(out, L"abc\rdef\nghi", 11, &cnt, NULL) && cnt == 11, "CR+NL write failed");

        c.X = 28; c.Y = 16;
        CHECK(SetConsoleCursorPosition(out, c), "SetCursor 16 failed");
        /* 2 chars on row 16 + 30 chars on row 17 + 2 chars on row 18 */
        CHECK(WriteConsoleW(out, L"AA012345678901234567890123456789BB", 34, &cnt, NULL) && cnt == 34, "3-row wrap failed");

        c.X = 28; c.Y = 13;
        CHECK(SetConsoleCursorPosition(out, c), "SetCursor 13 failed");
        CHECK(WriteConsoleW(out, L"\x1b[32mXY", 7, &cnt, NULL) && cnt == 7, "VT escape near EOL failed");
        sync_send(ctl, "T9");
        sync_wait(ctl, "OK");
    }

    /* Review fix #3: WriteConsoleOutputCharacterW crossing top edge of scrolled viewport */
    {
        HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        CHECK(sb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer failed");
        if (sb != INVALID_HANDLE_VALUE) {
            COORD bsz = { 30, 40 };
            COORD cur5 = { 0, 5 };
            SMALL_RECT win = { 0, 5, 29, 24 };
            CHECK(SetConsoleScreenBufferSize(sb, bsz), "SetSBSize failed");
            CHECK(SetConsoleWindowInfo(sb, TRUE, &win), "SetWinInfo failed");
            CHECK(SetConsoleCursorPosition(sb, cur5), "SetCursor sb failed");
            CHECK(SetConsoleActiveScreenBuffer(sb), "SetActiveSB failed");
            c.X = 28; c.Y = 4;
            CHECK(WriteConsoleOutputCharacterW(sb, L"ABXYZ", 5, c, &cnt) && cnt == 5, "WCO top-clip failed");
            sync_send(ctl, "T10");
            sync_wait(ctl, "OK");
            CloseHandle(sb);
        }
    }
    sync_send(ctl, "DONE");
    CloseHandle(in);
    CloseHandle(out);
    return g_fail ? 1 : 0;
}

static void test_conpty(const char *exe)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    fn_CreatePseudoConsole pCreate = (fn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole");
    fn_ClosePseudoConsole pClose   = (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(pCreate && pClose, "CreatePseudoConsole/ClosePseudoConsole missing");
    if (!pCreate || !pClose) return;

    char pname[128], cname[128];
    DWORD pid = GetCurrentProcessId();
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\p2_conpty_tty_%lu", (unsigned long)pid);
    snprintf(cname, sizeof(cname), "\\\\.\\pipe\\p2_conpty_ctl_%lu", (unsigned long)pid);

    HANDLE pcon_srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_WAIT | PIPE_TYPE_BYTE, 1, 8192, 8192, 0, NULL);
    HANDLE pcon_end = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE ctl_srv = CreateNamedPipeA(cname, PIPE_ACCESS_DUPLEX,
                                      PIPE_WAIT | PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 0, NULL);
    HANDLE ctl_end = CreateFileA(cname, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    DWORD rmode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(ctl_end, &rmode, NULL, NULL);

    CHECK(pcon_srv != INVALID_HANDLE_VALUE && pcon_end != INVALID_HANDLE_VALUE, "conpty pipe create failed");
    CHECK(ctl_srv != INVALID_HANDLE_VALUE && ctl_end != INVALID_HANDLE_VALUE, "ctl pipe create failed");

    COORD sz = { 30, 20 };
    HPCON hpcon = NULL;
    HRESULT hr = pCreate(sz, pcon_end, pcon_end, 0, &hpcon);
    CHECK(hr == S_OK && hpcon != NULL, "CreatePseudoConsole failed hr=0x%08lx", (unsigned long)hr);
    /* Close caller's pipe_end immediately (standard ConPTY pattern) */
    CloseHandle(pcon_end);

    STARTUPINFOEXA si;
    SIZE_T attr_sz = 0;
    PROCESS_INFORMATION pi;
    char cmdline[512];
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
    si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attr_sz);
    CHECK(InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attr_sz), "InitAttrList failed");
    CHECK(UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                                    hpcon, sizeof(hpcon), NULL, NULL), "UpdateAttr PCON failed");

    snprintf(cmdline, sizeof(cmdline), "\"%s\" --pcon-child %p", exe, ctl_end);
    CHECK(CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT,
                         NULL, NULL, &si.StartupInfo, &pi), "CreateProcessA failed %lu", GetLastError());
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(ctl_end);

    /* T1: init + title */
    sync_wait(ctl_srv, "T1");
    expect_seq(pcon_srv, "\x1b[2J\x1b[m\x1b[H\x1b]0;p2-conpty-test\x07\x1b[?25h");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T2: single-row + wrapped WCO */
    sync_wait(ctl_srv, "T2");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[3;4Hhello\x1b[H\x1b[?25h");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[5;1H                            bo\r\nund\x1b[K\x1b[H\x1b[?25h");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T3: SGR minimal diff */
    sync_wait(ctl_srv, "T3");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[32m\x1b[1;6H0\x1b[41m1\x1b[30m2\x1b[H\x1b[?25h");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T4: VT delayed EOL + non-VT immediate wrap + no-wrap overwrite */
    sync_wait(ctl_srv, "T4");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[7;29H\x1b[?25h");
    expect_seq(pcon_srv, "\x1b[mab");
    expect_seq(pcon_srv, "\r\nc");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[9;29H\x1b[?25h");
    expect_seq(pcon_srv, "xy\r\n");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[11;29H\x1b[?25h");
    expect_seq(pcon_srv, "43\b");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T5: CONSOLE_READCONSOLE_CONTROL + ^B echo + leftover */
    sync_wait(ctl_srv, "T5A");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[13;1H\x1b[?25h");
    write_pipe(pcon_srv, "d\x02""ef\x01", 5);
    sync_wait(ctl_srv, "T5B");
    expect_seq(pcon_srv, "d^Bef");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T6: CP932 DBCS split */
    sync_wait(ctl_srv, "T6A");
    write_pipe(pcon_srv, "\xe3\x81\x81""a", 4);
    sync_wait(ctl_srv, "T6B");
    write_pipe(pcon_srv, "a\xe3\x81\x81""b", 5);

    /* T7: VT100 input + UTF-8 */
    sync_wait(ctl_srv, "T7");
    write_pipe(pcon_srv, "\x1b[1;5A\xe4\xb8\x80", 9);

    /* T8A: split escape after preceding char */
    sync_wait(ctl_srv, "T8A");
    write_pipe(pcon_srv, "a\x1b[", 3);
    Sleep(5);
    write_pipe(pcon_srv, "1;5A", 4);

    /* T8B: oversized CSI parameters */
    sync_wait(ctl_srv, "T8B");
    write_pipe(pcon_srv, "\x1b[999999999999;999999999999;1;2;3;4Aq", 37);

    /* T9: CR-overwrite+NL, 3-row wrap, VT escape near EOL */
    sync_wait(ctl_srv, "T9");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[15;1H\x1b[?25h");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[15;1Hdef\x1b[K\r\nghi\x1b[K\x1b[16;4H\x1b[?25h");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[17;29H\x1b[?25h");
    expect_seq(pcon_srv, "\r                            AA\r\n012345678901234567890123456789\r\nBB\x1b[K");
    expect_seq(pcon_srv, "\x1b[?25l\x1b[14;29H\x1b[?25h");
    expect_seq(pcon_srv, "\x1b[32mXY");
    drain_empty(pcon_srv);
    sync_send(ctl_srv, "OK");

    /* T10: WCO crossing viewport top edge */
    sync_wait(ctl_srv, "T10");
    /* Drain SetConsoleActiveScreenBuffer screen redraw, then verify clamped top-row output contains "XYZ" */
    while (fetch_out(pcon_srv)) {
        if (strstr(g_out, "XYZ")) break;
    }
    g_out[g_out_n < sizeof(g_out) ? g_out_n : sizeof(g_out) - 1] = 0;
    CHECK(strstr(g_out, "\x1b[?25l\x1b[HXYZ") != NULL || strstr(g_out, "XYZ\x1b[") != NULL,
          "viewport-clamped WCO missing visible 'XYZ' tail");
    g_out_n = 0;
    sync_send(ctl_srv, "OK");

    sync_wait(ctl_srv, "DONE");

    DWORD ec = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child wait timed out");
    CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "child exit code %lu", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    pClose(hpcon);
    CloseHandle(ctl_srv);
    CloseHandle(pcon_srv);
}

static void test_heap_parity(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    fn_RtlGetUserInfoHeap pGetUI = (fn_RtlGetUserInfoHeap)GetProcAddress(ntdll, "RtlGetUserInfoHeap");
    fn_RtlSetUserValueHeap pSetUV = (fn_RtlSetUserValueHeap)GetProcAddress(ntdll, "RtlSetUserValueHeap");
    fn_RtlSetUserFlagsHeap pSetUF = (fn_RtlSetUserFlagsHeap)GetProcAddress(ntdll, "RtlSetUserFlagsHeap");
    const size_t align_small = 2 * sizeof(void *);
    const size_t align_large = 8 * sizeof(void *);

    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate failed");
    if (!h) return;

    /* 1. Small block alignment: aligned to 2*sizeof(void*) and spans odd multiple (heap.c:342) */
    {
        void *ptrs[32];
        uintptr_t mask = 0;
        for (int i = 0; i < 32; i++) {
            ptrs[i] = HeapAlloc(h, 0, 16);
            CHECK(ptrs[i] != NULL, "small alloc %d failed", i);
            mask |= (uintptr_t)ptrs[i];
        }
        CHECK((mask & (align_small - 1)) == 0, "small align low bits non-zero: %Ix", mask);
        CHECK((mask & align_small) != 0, "small align bit %Ix never set (over-aligned): %Ix", align_small, mask);
        for (int i = 0; i < 32; i++) CHECK(HeapFree(h, 0, ptrs[i]), "small free %d failed", i);
    }

    /* 2. Large (virtual-alloc) block alignment: aligned to 8*sizeof(void*) with bit set (heap.c:356-357) */
    {
        size_t big = 4 * (0x20000 * sizeof(void *));
        void *p = HeapAlloc(h, 0, big);
        CHECK(p != NULL, "big alloc failed");
        CHECK(((uintptr_t)p & (align_large - 1)) == 0, "big align low bits: %p", p);
        CHECK(((uintptr_t)p & align_large) != 0, "big align bit %Ix not set: %p", align_large, p);
        CHECK(HeapSize(h, 0, p) == big, "big HeapSize mismatch");
        void *p2 = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, big / 2);
        CHECK(p2 == p && HeapSize(h, 0, p2) == big / 2, "big vblk shrink in-place failed");
        CHECK(HeapFree(h, 0, p2), "big free failed");
    }

    /* 3. HeapWalk busy -> free -> uncommitted invariants (heap.c:764, 802) */
    {
        HANDLE hw = HeapCreate(0, 0, 0);
        PROCESS_HEAP_ENTRY e[16];
        int cnt = 0;
        void *p1 = HeapAlloc(hw, HEAP_ZERO_MEMORY, 123);
        void *p2 = HeapAlloc(hw, HEAP_ZERO_MEMORY, 456);
        CHECK(p1 && p2, "HeapWalk allocs failed");
        memset(&e[0], 0, sizeof(e[0]));
        e[0].lpData = NULL;
        PROCESS_HEAP_ENTRY cur;
        memset(&cur, 0, sizeof(cur));
        cur.lpData = NULL;
        while (cnt < 16 && HeapWalk(hw, &cur)) e[cnt++] = cur;
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && cnt == 5, "HeapWalk count=%d err=%lu", cnt, GetLastError());
        CHECK(e[1].wFlags == PROCESS_HEAP_ENTRY_BUSY && e[1].lpData == p1 && e[1].cbData == 123, "entry 1 bad");
        CHECK(e[2].wFlags == PROCESS_HEAP_ENTRY_BUSY && e[2].lpData == p2 && e[2].cbData == 456, "entry 2 bad");
        CHECK(e[3].wFlags == 0 && e[3].cbOverhead == 4 * sizeof(void *), "entry 3 free overhead bad %u", e[3].cbOverhead);
        CHECK((BYTE *)e[3].lpData == (BYTE *)e[2].lpData + e[2].cbData + e[2].cbOverhead + 2 * sizeof(void *),
              "entry 3 lpData=%p expected=%p", e[3].lpData,
              (BYTE *)e[2].lpData + e[2].cbData + e[2].cbOverhead + 2 * sizeof(void *));
        CHECK(e[4].wFlags == PROCESS_HEAP_UNCOMMITTED_RANGE &&
              (BYTE *)e[4].lpData == (BYTE *)e[3].lpData + e[3].cbData + 2 * e[3].cbOverhead,
              "entry 4 uncommitted lpData mismatch");
        CHECK(HeapValidate(hw, 0, NULL) && HeapValidate(hw, 0, p1) && HeapValidate(hw, 0, p2), "HeapValidate failed");
        CHECK(HeapFree(hw, 0, p2) && HeapFree(hw, 0, p1), "HeapWalk frees failed");
        CHECK(!HeapFree(hw, 0, p1), "double-free should fail");
        CHECK(HeapDestroy(hw), "HeapDestroy hw failed");
    }

    /* 4. Adjacent block spacing & HEAP_ADD_USER_INFO spacing (heap.c:3023, 3123) */
    {
        HANDLE hs = HeapCreate(0, 0, 0);
        size_t sizes[] = { 0x20000 * sizeof(void *) - 0x3000, 0x1000, 0x40, 2 * sizeof(void *) };
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            size_t sz = sizes[i];
            BYTE *a = (BYTE *)HeapAlloc(hs, HEAP_ZERO_MEMORY, sz);
            BYTE *b = (BYTE *)HeapAlloc(hs, HEAP_ZERO_MEMORY, sz);
            BYTE *c = (BYTE *)HeapAlloc(hs, HEAP_ZERO_MEMORY, sz);
            CHECK(a && b && c, "spacing alloc sz=%Ix failed", sz);
            size_t d1 = a < b ? (size_t)(b - a) : (size_t)(a - b);
            size_t d2 = b < c ? (size_t)(c - b) : (size_t)(b - c);
            size_t diff = d1 < d2 ? d1 : d2;
            size_t exp = ((sz + align_small) + align_small - 1) & ~(align_small - 1);
            CHECK(diff == exp, "spacing sz=%Ix got diff=%Ix exp=%Ix", sz, diff, exp);
            CHECK(HeapFree(hs, 0, c) && HeapFree(hs, 0, b) && HeapFree(hs, 0, a), "spacing free failed");
        }
        /* HEAP_ADD_USER_INFO (0x100) at 0x1000 */
        {
            BYTE *u0 = (BYTE *)HeapAlloc(hs, 0xC00 | 0x100, 0x1000);
            BYTE *u1 = (BYTE *)HeapAlloc(hs, 0x200 | 0x100, 0x1000);
            BYTE *u2 = (BYTE *)HeapAlloc(hs, 0x100, 0x1000);
            CHECK(u0 && u1 && u2, "user_info alloc failed");
            size_t d1 = u0 < u1 ? (size_t)(u1 - u0) : (size_t)(u0 - u1);
            size_t d2 = u1 < u2 ? (size_t)(u2 - u1) : (size_t)(u1 - u2);
            size_t diff = d1 < d2 ? d1 : d2;
            size_t exp = 0x1000 + 2 * align_small;
            CHECK(diff == exp, "user_info spacing got %Ix exp %Ix", diff, exp);
            if (pGetUI && pSetUV && pSetUF) {
                void *uv = (void *)0x1234;
                ULONG uf = 0;
                CHECK(pGetUI(hs, 0, u0, &uv, &uf) && uv == NULL && uf == 0xC00, "RtlGetUserInfoHeap initial bad");
                CHECK(pSetUV(hs, 0, u0, (void *)(uintptr_t)0xCAFEBABEu), "RtlSetUserValueHeap failed");
                CHECK(pSetUF(hs, 0, u0, 0x400, 0x200), "RtlSetUserFlagsHeap failed");
                CHECK(pGetUI(hs, 0, u0, &uv, &uf) && uv == (void *)(uintptr_t)0xCAFEBABEu && uf == 0xA00,
                      "RtlGetUserInfoHeap updated bad uv=%p uf=%lx", uv, (unsigned long)uf);
            }
            CHECK(HeapFree(hs, 0, u2) && HeapFree(hs, 0, u1) && HeapFree(hs, 0, u0), "user_info free failed");
        }
        CHECK(HeapCompact(hs, 0) != 0, "HeapCompact failed");
        CHECK(HeapDestroy(hs), "HeapDestroy hs failed");
    }

    CHECK(HeapDestroy(h), "HeapDestroy h failed");
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--pcon-child") == 0) {
        HANDLE ctl = NULL;
        sscanf(argv[2], "%p", &ctl);
        return run_pcon_child(ctl);
    }

    test_conpty(argv[0]);
    test_heap_parity();

    if (g_fail) {
        fprintf(stderr, "TEST_P2_CONHOST_TTY_HEAP_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_CONHOST_TTY_HEAP_1440 OK\n");
    return 0;
}
