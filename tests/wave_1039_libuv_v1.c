/* Wave 1039: what upstream libuv v1.51.0 (uv_run_tests_a.exe) needs of Windows, pinned one call at a time.
 *  1. connect to INADDR_ANY / in6addr_any: WSAEADDRNOTAVAIL (udp_connect, udp_connect6); a short or NULL address WSAEFAULT.
 *  2. an overlapped WSASendTo of a datagram over 65507 bytes pends and completes WSAEMSGSIZE (udp_dgram_too_big).
 *  3. ReadFile on a directory handle: ERROR_INVALID_FUNCTION (fs_read_dir, fs_open_flags); WriteFile on a read handle
 *     of one keeps ERROR_ACCESS_DENIED.
 *  4. CreateFile through a symlink to itself: ERROR_CANT_RESOLVE_FILENAME (fs_file_loop).
 *  5. GetDiskFreeSpaceW: a missing name ERROR_FILE_NOT_FOUND, a missing directory ERROR_PATH_NOT_FOUND (fs_get_system_error).
 *  6. CreateDirectory("bad>") ERROR_INVALID_NAME, CreateDirectory("dir:stream") ERROR_DIRECTORY (fs_invalid_mkdir_name).
 *  7. SetNamedPipeHandleState with a mode: a disk file ERROR_INVALID_PARAMETER, an anonymous pipe TRUE (pipe_connect_to_file).
 *  8. GetTempPathW with TMP set but empty: "\" (tmpdir).
 *  9. A watched directory removed: the pending ReadDirectoryChangesW completes ERROR_ACCESS_DENIED, the handle reports
 *     Directory and DeletePending (fs_event_watch_delete_dir).
 * 10. A console without a terminal (run with stdio redirected): CONIN$/CONOUT$ are console handles (GetFileType CHAR,
 *     GetConsoleMode), CONIN$ is waitable while input is queued, ReadConsoleW/ReadFile read written keys (a line, a
 *     blocked read woken by another thread), ENABLE_VIRTUAL_TERMINAL_INPUT turns F1 into ESC O P (tty_*).
 * Prints WAVE_1039 OK. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define WCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d)\n", __LINE__, #c, WSAGetLastError()); fails++; } } while (0)

static WCHAR dir[MAX_PATH];   /* this run's scratch directory */
static void path(WCHAR *out, const WCHAR *leaf) { swprintf(out, MAX_PATH, L"%ls\\%ls", dir, leaf); }

/* ------------------------------------------------------------------ 1. connect to the unspecified address */
static void test_connect_any(void)
{
    struct sockaddr_in a4 = { 0 };
    a4.sin_family = AF_INET; a4.sin_port = htons(9);
    for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
        SOCKET s = socket(AF_INET, type, 0);
        WCHECK(s != INVALID_SOCKET);
        WCHECK(connect(s, (struct sockaddr *)&a4, sizeof a4) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL);
        WCHECK(connect(s, NULL, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        WCHECK(connect(s, (struct sockaddr *)&a4, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        closesocket(s);
    }
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);   /* a real peer still connects */
    a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    WCHECK(connect(u, (struct sockaddr *)&a4, sizeof a4) == 0);
    closesocket(u);
    SOCKET u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u6 == INVALID_SOCKET) { printf("note: no IPv6, in6addr_any skipped\n"); return; }
    struct sockaddr_in6 a6 = { 0 };
    a6.sin6_family = AF_INET6; a6.sin6_port = htons(9);
    WCHECK(connect(u6, (struct sockaddr *)&a6, sizeof a6) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL);
    closesocket(u6);
}

/* ------------------------------------------------------------------ 2. an oversize datagram, overlapped */
static void test_dgram_too_big(void)
{
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    WCHECK(s != INVALID_SOCKET);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof a;
    WCHECK(bind(s, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(s, (struct sockaddr *)&a, &al) == 0);
    static char big[65536];
    WSABUF b = { sizeof big, big };
    WSAOVERLAPPED ov = { 0 };
    ov.hEvent = WSACreateEvent();
    DWORD n = 0, fl = 0;
    int rc = WSASendTo(s, &b, 1, &n, 0, (struct sockaddr *)&a, sizeof a, &ov, NULL);
    int e = WSAGetLastError();
    WCHECK(rc == 0 || (rc == SOCKET_ERROR && e == WSA_IO_PENDING));   /* never a synchronous WSAEMSGSIZE (libuv) */
    WCHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
    WCHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSAEMSGSIZE);
    /* a datagram that fits still goes */
    b.len = 100;
    WSAResetEvent(ov.hEvent);
    rc = WSASendTo(s, &b, 1, &n, 0, (struct sockaddr *)&a, sizeof a, &ov, NULL);
    WCHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING);
    WCHECK(WSAGetOverlappedResult(s, &ov, &n, TRUE, &fl) && n == 100);
    WSACloseEvent(ov.hEvent);
    closesocket(s);
    /* without an OVERLAPPED the error is synchronous */
    SOCKET t = socket(AF_INET, SOCK_DGRAM, 0);
    WCHECK(sendto(t, big, sizeof big, 0, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE);
    closesocket(t);
}

/* ------------------------------------------------------------------ 3-6. files */
static void test_files(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH];
    path(p, L"d");
    CHECK(CreateDirectoryW(p, NULL));
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    char buf[16]; DWORD n = 77;
    SetLastError(0);
    CHECK(!ReadFile(h, buf, sizeof buf, &n, NULL) && GetLastError() == ERROR_INVALID_FUNCTION && n == 0);
    CHECK(!WriteFile(h, buf, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);   /* the access check comes first */
    CloseHandle(h);

    path(p, L"loop");
    if (CreateSymbolicLinkW(p, p, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANT_RESOLVE_FILENAME);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        CHECK(DeleteFileW(p));
    } else printf("note: CreateSymbolicLinkW failed (%lu), the loop check skipped\n", GetLastError());

    DWORD spc, bps, fc, tc;
    CHECK(GetDiskFreeSpaceW(dir, &spc, &bps, &fc, &tc));
    path(p, L"missing");
    CHECK(!GetDiskFreeSpaceW(p, &spc, &bps, &fc, &tc) && GetLastError() == ERROR_FILE_NOT_FOUND);
    path(p, L"missing\\x");
    CHECK(!GetDiskFreeSpaceW(p, &spc, &bps, &fc, &tc) && GetLastError() == ERROR_PATH_NOT_FOUND);

    path(p, L"bad>");
    CHECK(!CreateDirectoryW(p, NULL) && GetLastError() == ERROR_INVALID_NAME);
    path(p, L"d:stream");
    CHECK(!CreateDirectoryW(p, NULL) && GetLastError() == ERROR_DIRECTORY);
    path(p, L"d::$DATA");
    CHECK(!CreateDirectoryW(p, NULL) && GetLastError() == ERROR_DIRECTORY);
    path(p, L"d\\sub");
    CHECK(CreateDirectoryW(p, NULL) && RemoveDirectoryW(p));
    path(p, L"d");
    CHECK(RemoveDirectoryW(p));

    /* 7. SetNamedPipeHandleState */
    path(q, L"f");
    h = CreateFileW(q, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    DWORD mode = PIPE_READMODE_BYTE;
    CHECK(!SetNamedPipeHandleState(h, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(h);
    DeleteFileW(q);
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, NULL, 0));
    CHECK(SetNamedPipeHandleState(r, &mode, NULL, NULL));
    CloseHandle(r); CloseHandle(w);
}

/* ------------------------------------------------------------------ 8. GetTempPathW, TMP empty */
static void test_tmp_empty(void)
{
    WCHAR old[MAX_PATH], t[MAX_PATH];
    DWORD ol = GetEnvironmentVariableW(L"TMP", old, MAX_PATH);
    CHECK(SetEnvironmentVariableW(L"TMP", L""));
    DWORD l = GetTempPathW(MAX_PATH, t);
    CHECK(l > 0 && l < 3 && t[0] == '\\');   /* libuv: under 3 characters is ENOENT */
    CHECK(SetEnvironmentVariableW(L"TMP", ol && ol < MAX_PATH ? old : NULL));
    l = GetTempPathW(MAX_PATH, t);
    CHECK(l >= 3 && t[l - 1] == '\\');
}

/* ------------------------------------------------------------------ 9. a watched directory removed */
static void test_watch_delete(void)
{
    WCHAR p[MAX_PATH];
    path(p, L"watched");
    CHECK(CreateDirectoryW(p, NULL));
    HANDLE h = CreateFileW(p, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    static DWORD buf[1024];
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD n = 0, filt = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME;
    CHECK(ReadDirectoryChangesW(h, buf, sizeof buf, FALSE, filt, NULL, &ov, NULL));
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT);   /* nothing yet */
    CHECK(RemoveDirectoryW(p));
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(h, &ov, &n, FALSE) && GetLastError() == ERROR_ACCESS_DENIED && n == 0);
    FILE_STANDARD_INFO si = { 0 };
    CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.Directory && si.DeletePending);
    /* a request after the removal fails the same way, synchronously or through the OVERLAPPED */
    ResetEvent(ov.hEvent);
    if (ReadDirectoryChangesW(h, buf, sizeof buf, FALSE, filt, NULL, &ov, NULL)) {
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
        CHECK(!GetOverlappedResult(h, &ov, &n, FALSE) && GetLastError() == ERROR_ACCESS_DENIED);
    } else CHECK(GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    /* a directory that stays reports no delete */
    path(p, L"kept");
    CHECK(CreateDirectoryW(p, NULL));
    h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.Directory && !si.DeletePending && si.NumberOfLinks == 1);
    CloseHandle(h);
    CHECK(RemoveDirectoryW(p));
}

/* ------------------------------------------------------------------ 10. a console without a terminal */
static HANDLE conin;
static void key(INPUT_RECORD *r, WORD vk, WCHAR c, BOOL down)
{
    memset(r, 0, sizeof *r);
    r->EventType = KEY_EVENT;
    r->Event.KeyEvent.bKeyDown = down; r->Event.KeyEvent.wRepeatCount = 1;
    r->Event.KeyEvent.wVirtualKeyCode = vk; r->Event.KeyEvent.uChar.UnicodeChar = c;
}
static void type(const WCHAR *s)
{
    INPUT_RECORD r[16]; DWORD k = 0, n = 0;
    for (; s[k] && k < 16; k++) key(&r[k], 0, s[k], TRUE);
    CHECK(WriteConsoleInputW(conin, r, k, &n) && n == k);
}
/* a read in a thread of its own, so that one that never ends is a failure and not a hang */
struct reader { DWORD want, got; char b[16]; BOOL ok; HANDLE t; };
static DWORD WINAPI read_thread(void *arg) { struct reader *r = arg; r->ok = ReadFile(conin, r->b, r->want, &r->got, NULL); return 0; }
static void read_start(struct reader *r, DWORD want)
{
    memset(r, 0, sizeof *r);
    r->want = want;
    r->t = CreateThread(NULL, 0, read_thread, r, 0, NULL);
}
static BOOL read_is(struct reader *r, const char *text)
{
    BOOL ended = WaitForSingleObject(r->t, 3000) == WAIT_OBJECT_0;
    if (!ended) { printf("    a read of %lu bytes never ended\n", r->want); CancelSynchronousIo(r->t); WaitForSingleObject(r->t, 3000); }
    CloseHandle(r->t);
    if (ended && r->ok && r->got == strlen(text) && !memcmp(r->b, text, r->got)) return TRUE;
    if (ended) printf("    a read of %lu bytes: ok %d, %lu bytes %02x %02x %02x %02x\n", r->want, r->ok, r->got, r->b[0] & 255, r->b[1] & 255, r->b[2] & 255, r->b[3] & 255);
    return FALSE;
}
static BOOL reads(DWORD want, const char *text) { struct reader r; read_start(&r, want); return read_is(&r, text); }
#define LINE_MODE (ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT)
/* what is left of a finished line stays text, whichever read takes it and how much of it fits (UTF-8 input) */
static void test_line_rest(void)
{
    DWORD n = 0;
    CHECK(SetConsoleMode(conin, LINE_MODE));
    /* Windows 11, sweep120 conread.utf8.2_letters.line3.raw3.line16: 3:C3A9C3 3:A90D0A waits, 3:7A0D0A (a read is full,
     * also with a part of a character, and the raw read takes its other part and the end of the line) */
    type(L"\x00E9\x00E9\r");
    CHECK(reads(3, "\xC3\xA9\xC3"));
    CHECK(SetConsoleMode(conin, 0));
    CHECK(reads(3, "\xA9\r\n"));
    CHECK(GetNumberOfConsoleInputEvents(conin, &n) && n == 0);   /* text, not keys */
    CHECK(SetConsoleMode(conin, LINE_MODE));
    type(L"z\r");
    CHECK(reads(16, "z\r\n"));
    CHECK(FlushConsoleInputBuffer(conin));

    type(L"\x00E9\x00E9\x00E9\r");   /* (bug: two events, and a '\n' in front of the next line) */
    CHECK(reads(2, "\xC3\xA9"));
    CHECK(SetConsoleMode(conin, 0));
    CHECK(reads(4, "\xC3\xA9\xC3\xA9"));
    CHECK(GetNumberOfConsoleInputEvents(conin, &n) && n == 0);
    CHECK(SetConsoleMode(conin, LINE_MODE));
    CHECK(reads(16, "\r\n"));
    type(L"x\r");
    CHECK(reads(16, "x\r\n"));
    CHECK(FlushConsoleInputBuffer(conin));

    struct reader a, b;   /* two reads wait: one takes the line, the other what it leaves (bug: nobody woke it) */
    read_start(&a, 2);
    read_start(&b, 2);
    Sleep(200);
    type(L"\x00E9\x00E9\r");
    CHECK(read_is(&a, "\xC3\xA9"));
    CHECK(read_is(&b, "\xC3\xA9"));
    CHECK(reads(16, "\r\n"));
    CHECK(FlushConsoleInputBuffer(conin));
}
static DWORD WINAPI typist(void *arg) { (void)arg; Sleep(100); type(L"z\r"); return 0; }

static void test_console(void)
{
    DWORD mode = 0, n = 0;
    CHECK(!GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode));   /* redirected stdin stays a file */
    conin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(conin != INVALID_HANDLE_VALUE);
    if (conin == INVALID_HANDLE_VALUE) return;
    CHECK(GetFileType(conin) == FILE_TYPE_CHAR);
    CHECK(GetConsoleMode(conin, &mode));
    CHECK(FlushConsoleInputBuffer(conin));
    CHECK(GetNumberOfConsoleInputEvents(conin, &n) && n == 0);
    CHECK(WaitForSingleObject(conin, 0) == WAIT_TIMEOUT);

    CHECK(SetConsoleMode(conin, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT));
    type(L"hi\r");
    CHECK(GetNumberOfConsoleInputEvents(conin, &n) && n == 3);
    CHECK(WaitForSingleObject(conin, 0) == WAIT_OBJECT_0);
    WCHAR wb[16] = { 0 };
    CHECK(ReadConsoleW(conin, wb, 16, &n, NULL) && n == 4 && !wmemcmp(wb, L"hi\r\n", 4));
    CHECK(WaitForSingleObject(conin, 0) == WAIT_TIMEOUT);   /* consumed */

    HANDLE t = CreateThread(NULL, 0, typist, NULL, 0, NULL);   /* a read with nothing queued waits for input */
    CHECK(ReadConsoleW(conin, wb, 16, &n, NULL) && n == 3 && !wmemcmp(wb, L"z\r\n", 3));
    WaitForSingleObject(t, 5000); CloseHandle(t);

    type(L"a\r");
    char cb[16];
    CHECK(ReadFile(conin, cb, sizeof cb, &n, NULL) && n == 3 && !memcmp(cb, "a\r\n", 3));
    /* multi-byte UTF-8 line split across a tight buffer: never drops input or hangs on pushed-back '\n' */
    UINT old_cp = GetConsoleCP();
    CHECK(SetConsoleCP(CP_UTF8));
    WCHAR u8line[3] = { 0x00E9, L'\r', 0 };
    type(u8line);
    CHECK(ReadFile(conin, cb, 3, &n, NULL) && n == 3 && (unsigned char)cb[0] == 0xC3 && (unsigned char)cb[1] == 0xA9 && cb[2] == '\r');
    CHECK(ReadFile(conin, cb, 3, &n, NULL) && n == 1 && cb[0] == '\n');
    type(u8line);   /* the rest of a line is not lost to a read in raw mode either */
    CHECK(ReadFile(conin, cb, 3, &n, NULL) && n == 3);
    CHECK(SetConsoleMode(conin, 0));
    CHECK(ReadFile(conin, cb, 3, &n, NULL) && n == 1 && cb[0] == '\n');
    CHECK(SetConsoleMode(conin, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT));
    type(L"\x00E9\x00E9\r");   /* nor reordered by one whose buffer ends inside it */
    CHECK(ReadFile(conin, cb, 2, &n, NULL) && n == 2 && !memcmp(cb, "\xC3\xA9", 2));
    CHECK(SetConsoleMode(conin, 0));
    CHECK(ReadFile(conin, cb, 2, &n, NULL) && n == 2 && !memcmp(cb, "\xC3\xA9", 2));
    CHECK(ReadFile(conin, cb, 3, &n, NULL) && n == 2 && !memcmp(cb, "\r\n", 2));
    CHECK(SetConsoleMode(conin, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT));
    test_line_rest();
    CHECK(SetConsoleCP(old_cp));
    type(L"b\r");
    CHECK(!ReadFile(conin, (void *)(ULONG_PTR)1, 16, &n, NULL) && GetLastError() == ERROR_NOACCESS);
    CHECK(FlushConsoleInputBuffer(conin));

    INPUT_RECORD r[4] = { 0 };
    key(&r[0], 'X', 'x', TRUE);
    CHECK(WriteConsoleInputW(conin, r, 1, &n) && n == 1);
    CHECK(ReadConsoleInputW(conin, r, 4, &n) && n == 1 && r[0].Event.KeyEvent.uChar.UnicodeChar == 'x');

    CHECK(SetConsoleMode(conin, ENABLE_VIRTUAL_TERMINAL_INPUT));
    key(&r[0], VK_F1, 0, TRUE); key(&r[1], VK_F1, 0, FALSE);
    CHECK(WriteConsoleInputW(conin, r, 2, &n) && n == 2);
    CHECK(ReadConsoleInputW(conin, r, 4, &n) && n == 3);
    CHECK(r[0].Event.KeyEvent.uChar.UnicodeChar == 0x1B && r[1].Event.KeyEvent.uChar.UnicodeChar == 'O' &&
          r[2].Event.KeyEvent.uChar.UnicodeChar == 'P' && r[0].Event.KeyEvent.bKeyDown);
    CHECK(SetConsoleMode(conin, mode));

    /* null buffers: Windows Server 2025 10.0.26100.34034, sweep118_win26100_{x64,x86}.tsv 276, 277, 280, 281, 296, 297,
     * 300, 301 (console.*.null, .null.count_0) */
    static const char *const calls[] = { "WriteConsoleInputW", "WriteConsoleInputA", "PeekConsoleInputW", "ReadConsoleInputW" };
    for (int i = 0; i < 4; i++) for (DWORD len = 0; len < 2; len++) {
        key(&r[0], 'X', 'x', TRUE);
        CHECK(WriteConsoleInputW(conin, r, 1, &n) && n == 1);
        n = 0x5555;
        SetLastError(0xDEAD);
        BOOL ok = i == 0 ? WriteConsoleInputW(conin, NULL, len, &n) : i == 1 ? WriteConsoleInputA(conin, NULL, len, &n)
                : i == 2 ? PeekConsoleInputW(conin, NULL, len, &n) : ReadConsoleInputW(conin, NULL, len, &n);
        DWORD e = GetLastError();
        if (ok != !len || e != (len ? ERROR_NOACCESS : 0xDEAD) || n) { printf("FAIL line %d: %s(NULL, %lu) = %d, error %lu, count %lu\n", __LINE__, calls[i], len, ok, e, n); fails++; }
        CHECK(FlushConsoleInputBuffer(conin));
    }
    SetLastError(0);
    CHECK(!WriteConsoleInputW(conin, NULL, 1, &n) && GetLastError() == ERROR_NOACCESS);   /* sweep118 276: 0/998 */
    CHECK(!WriteConsoleInputW(conin, (INPUT_RECORD *)(ULONG_PTR)16, 1, &n) && GetLastError() == ERROR_NOACCESS);
    CloseHandle(conin);

    HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(out != INVALID_HANDLE_VALUE);
    CONSOLE_SCREEN_BUFFER_INFO bi;
    CONSOLE_CURSOR_INFO ci;
    CHECK(GetFileType(out) == FILE_TYPE_CHAR);
    CHECK(GetConsoleMode(out, &mode));
    CHECK(GetConsoleScreenBufferInfo(out, &bi) && bi.dwSize.X > 0 && bi.dwSize.Y > 0);
    CHECK(GetConsoleCursorInfo(out, &ci) && ci.dwSize > 0);
    CloseHandle(out);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) { printf("FAIL WSAStartup\n"); return 1; }
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsw1039_%lu", tmp, GetCurrentProcessId());
    if (!CreateDirectoryW(dir, NULL)) { printf("FAIL scratch directory (%lu)\n", GetLastError()); return 1; }
    test_connect_any();
    test_dgram_too_big();
    test_files();
    test_tmp_empty();
    test_watch_delete();
    test_console();
    RemoveDirectoryW(dir);
    WSACleanup();
    if (fails) { printf("WAVE_1039 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1039 OK\n");
    return 0;
}
