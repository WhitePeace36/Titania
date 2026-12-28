/* Wave 969: Deep Codebase Audit #7 P0/P1 Console / DirWatch / Handle Broker / IMM32 regressions.
 *  - Default mode: console_output wrap/OOM/pointer hardening, dirwatch bad-ptr + VirtualFree'd async buf/ov,
 *    IMM32 huge clen + bad-ptr hardening.
 *  - "tty" mode (under script(1) pty): concurrent ReadConsoleInputW/A woken by WriteConsoleInputW/A
 *    (proves qlock is not held across blocking poll). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <imm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

/* the call raises an access violation */
static jmp_buf av_jmp;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(av_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#define CHECK_RAISES(...) do { \
    void *veh = AddVectoredExceptionHandler(1, on_av); \
    if (!setjmp(av_jmp)) { BOOL ok = (__VA_ARGS__); printf("FAIL line %d: %s = %d (error %lu), no exception\n", __LINE__, #__VA_ARGS__, ok, GetLastError()); fails++; } \
    RemoveVectoredExceptionHandler(veh); } while (0)

static void *alloc_noaccess_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(ULONG_PTR)0x10000;
}

/* ---- 1. Console input concurrent WriteConsoleInput wakes blocked ReadConsoleInput ---- */
struct con_reader_ctx {
    HANDLE in;
    BOOL ansi;
    volatile LONG started;
    BOOL ok;
    DWORD got;
    DWORD err;
    INPUT_RECORD rec;
};

static DWORD WINAPI con_reader_thread(void *arg)
{
    struct con_reader_ctx *c = (struct con_reader_ctx *)arg;
    InterlockedExchange(&c->started, 1);
    SetLastError(0);
    c->ok = c->ansi ? ReadConsoleInputA(c->in, &c->rec, 1, &c->got)
                    : ReadConsoleInputW(c->in, &c->rec, 1, &c->got);
    c->err = GetLastError();
    return 0;
}

static int test_console_input_tty(BOOL null_fd0)
{
    HANDLE in = null_fd0
        ? CreateFileW(L"Z:\\dev\\tty", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)
        : GetStdHandle(STD_INPUT_HANDLE);
    CHECK(in != INVALID_HANDLE_VALUE && in != NULL);
    if (in == INVALID_HANDLE_VALUE || in == NULL) return 1;
    CHECK(FlushConsoleInputBuffer(in));

    /* Windows Server 2025 10.0.26100.34034, sweep119_win26100_{x64,x86}.tsv concount.GetConsoleMode.noaccess: raises */
    void *bad = alloc_noaccess_page();
    CHECK_RAISES(GetConsoleMode(in, (DWORD *)bad));
    DWORD cmode = 0;
    CHECK(GetConsoleMode(in, &cmode));

    /* Wide: ReadConsoleInputW blocked on empty input woken by WriteConsoleInputW */
    struct con_reader_ctx c = {0};
    c.in = in;
    c.ansi = FALSE;
    HANDLE t = CreateThread(NULL, 0, con_reader_thread, &c, 0, NULL);
    CHECK(t != NULL);
    while (!InterlockedCompareExchange(&c.started, 0, 0)) Sleep(1);
    Sleep(80); /* let reader enter blocking poll (or skip /dev/null EOF onto wfd) */

    INPUT_RECORD inj;
    memset(&inj, 0, sizeof inj);
    inj.EventType = KEY_EVENT;
    inj.Event.KeyEvent.bKeyDown = TRUE;
    inj.Event.KeyEvent.wRepeatCount = 1;
    inj.Event.KeyEvent.wVirtualKeyCode = 'Z';
    inj.Event.KeyEvent.uChar.UnicodeChar = L'Z';
    DWORD written = 0;
    CHECK(WriteConsoleInputW(in, &inj, 1, &written) && written == 1);
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(c.ok && c.got == 1 && c.rec.EventType == KEY_EVENT &&
          c.rec.Event.KeyEvent.wVirtualKeyCode == 'Z' &&
          c.rec.Event.KeyEvent.uChar.UnicodeChar == L'Z');

    /* ANSI: ReadConsoleInputA blocked on empty input woken by WriteConsoleInputA */
    memset(&c, 0, sizeof c);
    c.in = in;
    c.ansi = TRUE;
    t = CreateThread(NULL, 0, con_reader_thread, &c, 0, NULL);
    CHECK(t != NULL);
    while (!InterlockedCompareExchange(&c.started, 0, 0)) Sleep(1);
    Sleep(80);

    memset(&inj, 0, sizeof inj);
    inj.EventType = KEY_EVENT;
    inj.Event.KeyEvent.bKeyDown = TRUE;
    inj.Event.KeyEvent.wRepeatCount = 1;
    inj.Event.KeyEvent.wVirtualKeyCode = 'Q';
    inj.Event.KeyEvent.uChar.AsciiChar = 'q';
    written = 0;
    CHECK(WriteConsoleInputA(in, &inj, 1, &written) && written == 1);
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(c.ok && c.got == 1 && c.rec.EventType == KEY_EVENT &&
          c.rec.Event.KeyEvent.wVirtualKeyCode == 'Q' &&
          c.rec.Event.KeyEvent.uChar.AsciiChar == 'q');

    /* Two concurrent blocked readers + concurrent Peek/GetNumberOf must not race fd 0 or block */
    if (!null_fd0) {
        struct con_reader_ctx c1 = {0}, c2 = {0};
        c1.in = in; c2.in = in;
        HANDLE t1 = CreateThread(NULL, 0, con_reader_thread, &c1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, con_reader_thread, &c2, 0, NULL);
        CHECK(t1 != NULL && t2 != NULL);
        while (!InterlockedCompareExchange(&c1.started, 0, 0) || !InterlockedCompareExchange(&c2.started, 0, 0)) Sleep(1);
        Sleep(80);
        DWORD nev = 99, peeked = 99;
        INPUT_RECORD pr;
        CHECK(GetNumberOfConsoleInputEvents(in, &nev) && nev == 0);
        CHECK(PeekConsoleInputW(in, &pr, 1, &peeked) && peeked == 0);
        INPUT_RECORD pair[2];
        memset(pair, 0, sizeof pair);
        pair[0].EventType = KEY_EVENT; pair[0].Event.KeyEvent.bKeyDown = TRUE; pair[0].Event.KeyEvent.wRepeatCount = 1;
        pair[0].Event.KeyEvent.wVirtualKeyCode = 'X'; pair[0].Event.KeyEvent.uChar.UnicodeChar = L'X';
        pair[1] = pair[0]; pair[1].Event.KeyEvent.wVirtualKeyCode = 'Y'; pair[1].Event.KeyEvent.uChar.UnicodeChar = L'Y';
        written = 0;
        CHECK(WriteConsoleInputW(in, pair, 2, &written) && written == 2);
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0);
        CloseHandle(t1); CloseHandle(t2);
        CHECK(c1.ok && c1.got == 1 && c2.ok && c2.got == 1);
    }

    if (null_fd0) CloseHandle(in);
    if (!fails) printf(null_fd0 ? "WAVE_969 TTYNULL OK\n" : "WAVE_969 TTY OK\n");
    return fails != 0;
}

/* ---- 2 & 3. Console output 32-bit wrap / OOM cap / unprobed pointers ---- */
static DWORD WINAPI console_lock_probe_thread(void *arg)
{
    HANDLE b = (HANDLE)arg;
    CONSOLE_SCREEN_BUFFER_INFO info;
    return GetConsoleScreenBufferInfo(b, &info) ? 0 : 1;
}

static void test_console_output(void *bad)
{
    HANDLE b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    if (b == INVALID_HANDLE_VALUE) return;

    CONSOLE_SCREEN_BUFFER_INFO info;
    CHECK(GetConsoleScreenBufferInfo(b, &info));
    DWORD total = (DWORD)info.dwSize.X * (DWORD)info.dwSize.Y;
    CHECK(total > 0);

    DWORD got = 0;
    COORD zero = {0, 0};
    CHECK(WriteConsoleOutputCharacterW(b, L"HelloWave969", 12, zero, &got) && got == 12);

    /* 32-bit n + 1 wrap & 4.29 GiB OOM guard on ReadConsoleOutputCharacterA */
    char *full = (char *)malloc(total + 16);
    CHECK(full != NULL);
    if (full) {
        memset(full, 0, total + 16);
        got = 0;
        CHECK(ReadConsoleOutputCharacterA(b, full, 0xFFFFFFFFu, zero, &got) && got == total);
        CHECK(memcmp(full, "HelloWave969", 12) == 0);
        free(full);
    }

    /* ReadConsoleOutputCharacterA hitting a guard page with n = 0xFFFFFFFF fails cleanly */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two != NULL);
    if (two) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp));
        char *near_end = (char *)(two + 4096 - 16);
        SetLastError(0);
        CHECK(!ReadConsoleOutputCharacterA(b, near_end, 0xFFFFFFFFu, zero, &got) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!WriteConsoleOutputCharacterA(b, near_end, 0xFFFFFFFFu, zero, &got) && GetLastError() == ERROR_NOACCESS);
        VirtualFree(two, 0, MEM_RELEASE);
    }

    /* Invalid dimensions (<= 0 or smaller than window) must fail with ERROR_INVALID_PARAMETER on both arches */
    {
        COORD bad_dims[3] = { {0, 25}, {-1, 25}, {1, 1} };
        for (int i = 0; i < 3; i++) {
            SetLastError(0);
            CHECK(!SetConsoleScreenBufferSize(b, bad_dims[i]) && GetLastError() == ERROR_INVALID_PARAMETER);
        }
    }
#ifndef _WIN64
    /* Artificial MAX_CONSOLE_CELLS cap removed in 287f9ba6e; on 32-bit, 32767x32767 overflows size_t -> ENOMEM */
    COORD huge = {32767, 32767};
    SetLastError(0);
    CHECK(!SetConsoleScreenBufferSize(b, huge) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);

    CONSOLE_SCREEN_BUFFER_INFOEX ex;
    memset(&ex, 0, sizeof ex);
    ex.cbSize = sizeof ex;
    CHECK(GetConsoleScreenBufferInfoEx(b, &ex));
    ex.dwSize = huge;
    SetLastError(0);
    CHECK(!SetConsoleScreenBufferInfoEx(b, &ex) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
#endif

    /* Bad pointers must not leak lock/nosuspend. Structures raise (sweep125_win26100_{x64,x86}.tsv conbuf.<name>.noaccess,
     * GetConsoleMode sweep119 concount.GetConsoleMode.noaccess), character buffers fail with ERROR_NOACCESS */
    CHECK_RAISES(GetConsoleScreenBufferInfo(b, (CONSOLE_SCREEN_BUFFER_INFO *)bad));
    CHECK_RAISES(GetConsoleScreenBufferInfoEx(b, (CONSOLE_SCREEN_BUFFER_INFOEX *)bad));
    CHECK_RAISES(SetConsoleScreenBufferInfoEx(b, (CONSOLE_SCREEN_BUFFER_INFOEX *)bad));
    CHECK_RAISES(GetConsoleCursorInfo(b, (CONSOLE_CURSOR_INFO *)bad));
    CHECK_RAISES(SetConsoleCursorInfo(b, (const CONSOLE_CURSOR_INFO *)bad));
    SetLastError(0);
    CHECK(!WriteConsoleOutputCharacterW(b, (const WCHAR *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!WriteConsoleOutputCharacterA(b, (const char *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!WriteConsoleOutputAttribute(b, (const WORD *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ReadConsoleOutputCharacterW(b, (WCHAR *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ReadConsoleOutputCharacterA(b, (char *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ReadConsoleOutputAttribute(b, (WORD *)bad, 4, zero, &got) && GetLastError() == ERROR_NOACCESS);

    SMALL_RECT rect = {0, 0, 1, 1};
    COORD sz2 = {2, 2};
    /* Windows Server 2025 10.0.26100.34034, sweep125_win26100_{x64,x86}.tsv 11, 29 (conbuf.{Write,Read}ConsoleOutputW.noaccess.2x2) */
    CHECK_RAISES(WriteConsoleOutputW(b, (const CHAR_INFO *)bad, sz2, zero, &rect));
    CHECK_RAISES(ReadConsoleOutputW(b, (CHAR_INFO *)bad, sz2, zero, &rect));
    CHAR_INFO fillc;
    fillc.Char.UnicodeChar = L' ';
    fillc.Attributes = 7;
    CHECK_RAISES(ScrollConsoleScreenBufferW(b, (const SMALL_RECT *)bad, NULL, (COORD){0, 1}, &fillc));
    CHECK_RAISES(ScrollConsoleScreenBufferW(b, &rect, (const SMALL_RECT *)bad, (COORD){0, 1}, &fillc));
    CHECK_RAISES(SetConsoleWindowInfo(b, TRUE, (const SMALL_RECT *)bad));
    SetLastError(0);
    CHECK(!SetConsoleTitleW((const WCHAR *)bad) && GetLastError() == ERROR_INVALID_ACCESS);   /* sweep125 conbuf.SetConsoleTitleW.noaccess: 0/12 */
    SetLastError(0);
    CHECK(!SetConsoleTitleA((const char *)bad) && GetLastError() == ERROR_INVALID_ACCESS);   /* sweep148 con3.SetConsoleTitleA.noaccess: 0/12 */
    CHECK_RAISES(GetConsoleMode(b, (DWORD *)bad));
    DWORD cmode = 0;
    CHECK(GetConsoleMode(b, &cmode));

    /* Prove console_output::lock is still completely healthy on main thread AND another thread */
    CHECK(GetConsoleScreenBufferInfo(b, &info));
    WCHAR wbuf[16] = {0};
    CHECK(ReadConsoleOutputCharacterW(b, wbuf, 12, zero, &got) && got == 12 && memcmp(wbuf, L"HelloWave969", 24) == 0);
    HANDLE th = CreateThread(NULL, 0, console_lock_probe_thread, b, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        DWORD ec = 1;
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(th, &ec) && ec == 0);
        CloseHandle(th);
    }

    CloseHandle(b);
}

/* ---- 4. DirWatch bad pointers + VirtualFree'd async buffer & OVERLAPPED ---- */
static volatile LONG dw_cb_called;
static DWORD dw_cb_err;
static void WINAPI dw_comp_routine(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)bytes;
    (void)ov;
    dw_cb_err = err;
    InterlockedIncrement(&dw_cb_called);
}

static void touch_file(const WCHAR *dir, const WCHAR *name)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\%ls", dir, name);
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
}

static void delete_file_rel(const WCHAR *dir, const WCHAR *name)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\%ls", dir, name);
    DeleteFileW(p);
}

static void test_dirwatch(void *bad)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(root, MAX_PATH, L"%lsttw969_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(root, NULL));

    HANDLE d = CreateFileW(root, FILE_LIST_DIRECTORY,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(d != INVALID_HANDLE_VALUE);
    if (d == INVALID_HANDLE_VALUE) { RemoveDirectoryW(root); return; }

    static BYTE sbuf[4096] __attribute__((aligned(8)));
    DWORD br = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ov.hEvent != NULL);

    /* Up-front pointer probes for buf, ov, ret */
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(d, bad, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, NULL, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(d, sbuf, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, (OVERLAPPED *)bad, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(d, sbuf, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, (DWORD *)bad, NULL, NULL) && GetLastError() == ERROR_NOACCESS);
    /* Async ReadDirectoryChangesW ignores lpBytesReturned (bad non-null ret must NOT fail) */
    ResetEvent(ov.hEvent);
    CHECK(ReadDirectoryChangesW(d, sbuf, sizeof sbuf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, (DWORD *)bad, &ov, NULL));
    CHECK(CancelIoEx(d, &ov));
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);

    /* Async ReadDirectoryChangesW whose guest buffer is VirtualFree'd BEFORE a file change fires */
    void *dyn_buf = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(dyn_buf != NULL);
    if (dyn_buf) {
        ResetEvent(ov.hEvent);
        CHECK(ReadDirectoryChangesW(d, dyn_buf, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL));
        CHECK(VirtualFree(dyn_buf, 0, MEM_RELEASE));
        /* Trigger inotify on native watcher thread */
        touch_file(root, L"freed_buf.txt");
        CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
        br = 999;
        CHECK(GetOverlappedResult(d, &ov, &br, FALSE) && br == 0); /* ST_NOTIFY_ENUM_DIR fallback */
        delete_file_rel(root, L"freed_buf.txt");
    }

    /* Async ReadDirectoryChangesW with completion routine whose OVERLAPPED is VirtualFree'd before change */
    OVERLAPPED *dyn_ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(dyn_ov != NULL);
    if (dyn_ov) {
        InterlockedExchange(&dw_cb_called, 0);
        CHECK(ReadDirectoryChangesW(d, sbuf, sizeof sbuf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, dyn_ov, dw_comp_routine));
        CHECK(VirtualFree(dyn_ov, 0, MEM_RELEASE));
        touch_file(root, L"freed_ov.txt");
        for (int i = 0; i < 40 && !InterlockedCompareExchange(&dw_cb_called, 0, 0); i++) SleepEx(50, TRUE);
        CHECK(dw_cb_called == 1 && dw_cb_err == 0);
        delete_file_rel(root, L"freed_ov.txt");
    }

    /* Prove native watcher thread survived both freed-pointer deliveries and still delivers normal events */
    ResetEvent(ov.hEvent);
    CHECK(ReadDirectoryChangesW(d, sbuf, sizeof sbuf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL));
    touch_file(root, L"alive.txt");
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
    br = 0;
    CHECK(GetOverlappedResult(d, &ov, &br, FALSE) && br > 0);
    delete_file_rel(root, L"alive.txt");

    CloseHandle(ov.hEvent);
    CloseHandle(d);
    RemoveDirectoryW(root);
}

/* ---- 7. IMM32 huge clen & bad pointers ---- */
static void test_imm(void *bad)
{
    HIMC imc = ImmCreateContext();
    CHECK(imc != NULL);
    if (!imc) return;

    CHECK(ImmSetCompositionStringW(imc, SCS_SETSTR, L"hi", 4, NULL, 0));

    /* Huge clen exceeding readable input buffer rejected cleanly without unbounded allocation */
    SetLastError(0);
    CHECK(!ImmSetCompositionStringW(imc, SCS_SETSTR, L"hi", (1u << 20) + 2, NULL, 0) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ImmSetCompositionStringW(imc, SCS_SETSTR, L"hi", 0xFFFFFFFFu, NULL, 0) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ImmSetCompositionStringA(imc, SCS_SETSTR, "hi", 0xFFFFFFFFu, NULL, 0) && GetLastError() == ERROR_NOACCESS);

    /* Unreadable comp pointer rejected cleanly */
    SetLastError(0);
    CHECK(!ImmSetCompositionStringW(imc, SCS_SETSTR, bad, 16, NULL, 0) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!ImmSetCompositionStringA(imc, SCS_SETSTR, bad, 16, NULL, 0) && GetLastError() == ERROR_NOACCESS);

    /* Unwritable output buf in ImmGetCompositionStringW/A rejected cleanly */
    CHECK(ImmGetCompositionStringW(imc, GCS_COMPSTR, bad, 16) == IMM_ERROR_GENERAL);
    CHECK(ImmGetCompositionStringA(imc, GCS_COMPSTR, bad, 16) == IMM_ERROR_GENERAL);

    /* Original composition string untouched and readable into valid buffer */
    WCHAR wbuf[16] = {0};
    CHECK(ImmGetCompositionStringW(imc, GCS_COMPSTR, wbuf, sizeof wbuf) == 4 && memcmp(wbuf, L"hi", 4) == 0);
    ImmDestroyContext(imc);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "tty")) return test_console_input_tty(FALSE);
    if (argc > 1 && !strcmp(argv[1], "ttynull")) return test_console_input_tty(TRUE);

    void *bad = alloc_noaccess_page();
    test_console_output(bad);
    test_dirwatch(bad);
    test_imm(bad);

    if (!fails) printf("WAVE_969 OK\n");
    return fails != 0;
}
