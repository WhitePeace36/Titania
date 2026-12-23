/*
 * wave_956.c - Regression test for Wave 956 (Win11 10.0.26100 Sweep Pack 11 + Oracle overlap).
 * Covers:
 *   1. Named pipes: open_mode reserved bits, empty/non-pipe names, max_inst vs FIRST_PIPE_INSTANCE
 *      precedence, local collection-count rejection, DisconnectNamedPipe on dropped client handle.
 *   2. Files/Find/Copy/Move/EOF: FindFirstFileExW/A bad flags & LimitToDevices, FindClose(bogus vs INVALID),
 *      CopyFileExW bad flags, MoveFileExW NULL dst without DELAY_UNTIL_REBOOT, MoveFileExW dir-onto-file
 *      replace + directory size == 0 in GetFileAttributesEx/FindFirstFile/GetFileInformationByHandle,
 *      SetEndOfFile huge offset rejection.
 *   3. Registry: RegCreateKeyExW *disp untouched on failure, RegOpenKeyExW/A sam=0 & ACCESS_SYSTEM_SECURITY
 *      -> ERROR_ACCESS_DENIED, RegQueryValueExW missing / RegEnumValueW end zero *lpType,
 *      RegSetValueExW/A & RegDeleteKeyExW/A nonzero Reserved -> ERROR_INVALID_PARAMETER,
 *      KnownDLLs registry key omits kernel32 (matching Win11 26100).
 *   4. Process: CreateProcessW non-empty text .exe -> ERROR_EXE_MACHINE_TYPE_MISMATCH (216) vs empty .exe (193),
 *      EXTENDED_STARTUPINFO_PRESENT with short cb -> ERROR_INVALID_PARAMETER.
 *   5. Winsock: closesocket(INVALID_SOCKET) pre-WSAStartup -> WSAENOTSOCK, setsockopt neg optlen
 *      (x64 WSAENOBUFS / x86 WSAEFAULT), bind family mismatch -> WSAEAFNOSUPPORT,
 *      connect(AF_UNSPEC) non-zero addr -> WSAEAFNOSUPPORT (all-zero disconnects UDP),
 *      listen/connect/accept/getpeername/select clear WSALastError on success.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void put_file(const WCHAR *p, const void *d, DWORD n)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, d, n, &w, NULL); CloseHandle(h); }
}

static void test_pipes(DWORD pid)
{
    WCHAR pn1[128], pn2[128];
    swprintf(pn1, 128, L"\\\\.\\pipe\\tt_w956_%lu_a", (unsigned long)pid);
    swprintf(pn2, 128, L"\\\\.\\pipe\\tt_w956_%lu_b", (unsigned long)pid);

    /* Invalid dwOpenMode bit 4 */
    HANDLE h = CreateNamedPipeW(pn1, PIPE_ACCESS_DUPLEX | 4, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "openmode bit4 gle=%lu", (unsigned long)GetLastError());

    /* Empty name vs non-pipe \\.\ device vs bare non-pipe name */
    h = CreateNamedPipeW(L"", PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "empty pipe name gle=%lu", (unsigned long)GetLastError());
    h = CreateNamedPipeW(L"\\\\.\\tt_w956_notpipe", PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "notpipe ns gle=%lu", (unsigned long)GetLastError());
    h = CreateNamedPipeW(L"not_a_pipe_name", PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "bare bad pipe name gle=%lu", (unsigned long)GetLastError());

    /* max_inst=1 takes precedence over FILE_FLAG_FIRST_PIPE_INSTANCE -> ERROR_PIPE_BUSY;
     * max_inst=2 allows checking FILE_FLAG_FIRST_PIPE_INSTANCE -> ERROR_ACCESS_DENIED. */
    HANDLE p1 = CreateNamedPipeW(pn1, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    CHECK(p1 != INVALID_HANDLE_VALUE, "create p1");
    h = CreateNamedPipeW(pn1, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE, 255, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY,
          "first_inst on max1 gle=%lu", (unsigned long)GetLastError());

    HANDLE p2 = CreateNamedPipeW(pn2, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 2, 4096, 4096, 0, NULL);
    CHECK(p2 != INVALID_HANDLE_VALUE, "create p2");
    h = CreateNamedPipeW(pn2, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE, 2, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
          "first_inst on max2 gle=%lu", (unsigned long)GetLastError());
    CloseHandle(p2);

    /* Client end: SetNamedPipeHandleState max_coll on local pipe -> ERROR_INVALID_PARAMETER;
     * DisconnectNamedPipe on dropped client -> ERROR_PIPE_NOT_CONNECTED. */
    HANDLE c1 = CreateFileW(pn1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c1 != INVALID_HANDLE_VALUE, "open c1");
    DWORD mx = 8;
    CHECK(!SetNamedPipeHandleState(c1, NULL, &mx, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "set_collect_local gle=%lu", (unsigned long)GetLastError());
    CHECK(DisconnectNamedPipe(p1), "disconnect server");
    CHECK(!DisconnectNamedPipe(c1) && GetLastError() == ERROR_PIPE_NOT_CONNECTED,
          "disconnect dropped client gle=%lu", (unsigned long)GetLastError());
    CloseHandle(c1);
    CloseHandle(p1);
}

static void test_files(const WCHAR *dir)
{
    WCHAR p[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], d1[MAX_PATH], pat[MAX_PATH];
    swprintf(f1, MAX_PATH, L"%ls\\f1.txt", dir);
    swprintf(f2, MAX_PATH, L"%ls\\f2.txt", dir);
    swprintf(d1, MAX_PATH, L"%ls\\sub", dir);
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    put_file(f1, "hello", 5);
    CreateDirectoryW(d1, NULL);

    /* FindFirstFileExW/A bad flags & LimitToDevices */
    WIN32_FIND_DATAW fdw;
    HANDLE hf = FindFirstFileExW(pat, FindExInfoStandard, &fdw, FindExSearchNameMatch, NULL, 0x100);
    CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "find bad flags gle=%lu", (unsigned long)GetLastError());
    hf = FindFirstFileExW(pat, FindExInfoStandard, &fdw, FindExSearchLimitToDevices, NULL, 0);
    CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOT_SUPPORTED,
          "find op_devices gle=%lu", (unsigned long)GetLastError());

    /* FindClose: INVALID_HANDLE_VALUE -> 6, bogus -> 998 */
    CHECK(!FindClose(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "FindClose(INVALID) gle=%lu", (unsigned long)GetLastError());
    CHECK(!FindClose((HANDLE)(uintptr_t)0xdeadbeefu) && GetLastError() == ERROR_NOACCESS,
          "FindClose(BADH) gle=%lu", (unsigned long)GetLastError());

    /* CopyFileExW bad flags */
    CHECK(!CopyFileExW(f1, f2, NULL, NULL, NULL, 0x80000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CopyFileExW bad flags gle=%lu", (unsigned long)GetLastError());

    /* MoveFileExW NULL dst without DELAY_UNTIL_REBOOT -> ERROR_PATH_NOT_FOUND & file preserved */
    CHECK(!MoveFileExW(f1, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "MoveFileExW(NULL, 0) gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES, "f1 still exists");

    /* MoveFileExW dir onto file with MOVEFILE_REPLACE_EXISTING succeeds; dir size == 0 */
    put_file(f2, "xx", 2);
    CHECK(MoveFileExW(d1, f2, MOVEFILE_REPLACE_EXISTING),
          "MoveFileExW dir onto file gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(d1) == INVALID_FILE_ATTRIBUTES, "d1 moved away");
    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesExW(f2, GetFileExInfoStandard, &fad) &&
          (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
          fad.nFileSizeHigh == 0 && fad.nFileSizeLow == 0,
          "replaced dir attr=0x%lx sz=%lu:%lu", (unsigned long)fad.dwFileAttributes,
          (unsigned long)fad.nFileSizeHigh, (unsigned long)fad.nFileSizeLow);

    /* FindFirstFileW & GetFileInformationByHandle report size 0 for directories */
    hf = FindFirstFileW(f2, &fdw);
    CHECK(hf != INVALID_HANDLE_VALUE && fdw.nFileSizeHigh == 0 && fdw.nFileSizeLow == 0,
          "FindFirstFileW dir size=%lu:%lu", (unsigned long)fdw.nFileSizeHigh, (unsigned long)fdw.nFileSizeLow);
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
    HANDLE hd = CreateFileW(f2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION bhfi;
        CHECK(GetFileInformationByHandle(hd, &bhfi) && bhfi.nFileSizeHigh == 0 && bhfi.nFileSizeLow == 0,
              "GetFileInformationByHandle dir size=%lu:%lu", (unsigned long)bhfi.nFileSizeHigh, (unsigned long)bhfi.nFileSizeLow);
        CloseHandle(hd);
    }

    /* SetEndOfFile huge offset -> ERROR_INVALID_PARAMETER, file size untouched */
    swprintf(p, MAX_PATH, L"%ls\\eof.bin", dir);
    put_file(p, "", 0);
    HANDLE he = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(he != INVALID_HANDLE_VALUE, "open eof.bin");
    LARGE_INTEGER li; li.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
    CHECK(SetFilePointerEx(he, li, NULL, FILE_BEGIN), "seek huge");
    CHECK(!SetEndOfFile(he) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetEndOfFile huge gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesExW(p, GetFileExInfoStandard, &fad) && fad.nFileSizeHigh == 0 && fad.nFileSizeLow == 0,
          "eof.bin still 0 bytes");
    CloseHandle(he);

    /* Moving a directory onto a file inside itself must fail without deleting the target file */
    WCHAR self_file[MAX_PATH];
    swprintf(self_file, MAX_PATH, L"%ls\\keep.txt", f2);
    put_file(self_file, "keep", 4);
    CHECK(!MoveFileExW(f2, self_file, MOVEFILE_REPLACE_EXISTING),
          "MoveFileExW(dir, dir\\file) unexpectedly succeeded");
    CHECK(GetFileAttributesExW(self_file, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 4,
          "dir\\keep.txt must survive failed self-move");
    DeleteFileW(self_file);

    DeleteFileW(p);
    DeleteFileW(f1);
    RemoveDirectoryW(f2);
}

static void test_registry(void)
{
    typedef LONG (WINAPI *fn_CK)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
    typedef LONG (WINAPI *fn_OK)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
    typedef LONG (WINAPI *fn_Close)(HKEY);
    typedef LONG (WINAPI *fn_SV)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *fn_QV)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    typedef LONG (WINAPI *fn_EV)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    typedef LONG (WINAPI *fn_DK)(HKEY, LPCWSTR, REGSAM, DWORD);
    typedef LONG (WINAPI *fn_DT)(HKEY, LPCWSTR);
    fn_CK pCK = (fn_CK)gpa("advapi32.dll", "RegCreateKeyExW");
    fn_OK pOK = (fn_OK)gpa("advapi32.dll", "RegOpenKeyExW");
    fn_Close pClose = (fn_Close)gpa("advapi32.dll", "RegCloseKey");
    fn_SV pSV = (fn_SV)gpa("advapi32.dll", "RegSetValueExW");
    fn_QV pQV = (fn_QV)gpa("advapi32.dll", "RegQueryValueExW");
    fn_EV pEV = (fn_EV)gpa("advapi32.dll", "RegEnumValueW");
    fn_DK pDK = (fn_DK)gpa("advapi32.dll", "RegDeleteKeyExW");
    fn_DT pDT = (fn_DT)gpa("advapi32.dll", "RegDeleteTreeW");
    CHECK(pCK && pOK && pClose && pSV && pQV && pEV && pDK && pDT, "advapi32 reg fns");
    if (!pCK || !pOK || !pClose || !pSV || !pQV || !pEV || !pDK || !pDT) return;

    const WCHAR *root = L"Software\\TitaniaWave956Tmp";
    pDT(HKEY_CURRENT_USER, root);
    HKEY hr = NULL, hv = NULL, hk = NULL;
    DWORD disp = 0xDEADBEEFu;
    CHECK(pCK(HKEY_CURRENT_USER, root, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hr, &disp) == 0 && disp == REG_CREATED_NEW_KEY, "create root");
    CHECK(pCK(hr, L"vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hv, &disp) == 0, "create vol");

    /* RegCreateKeyExW leaves *lpdwDisposition untouched on error */
    disp = 0xDEADBEEFu;
    CHECK(pCK(hv, L"c", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, &disp) == ERROR_CHILD_MUST_BE_VOLATILE && disp == 0xDEADBEEFu,
          "nonvol under vol disp=0x%lx", (unsigned long)disp);
    disp = 0xDEADBEEFu;
    CHECK(pCK(hr, L"\\lead", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp) == ERROR_BAD_PATHNAME && disp == 0xDEADBEEFu,
          "leading bs disp=0x%lx", (unsigned long)disp);
    disp = 0xDEADBEEFu;
    CHECK(pCK((HKEY)(uintptr_t)0xdeadbeefu, L"x", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp) == ERROR_INVALID_HANDLE && disp == 0xDEADBEEFu,
          "bad hkey disp=0x%lx", (unsigned long)disp);

    /* RegCreateKeyExW with sam=0 creates the key and gives a handle that may do nothing (Win11 26100,
     * q1440.regsam.RegCreateKeyExW.new.sam_0) */
    hk = NULL; disp = 0xDEADBEEFu;
    CHECK(pCK(hr, L"phantom_sam0", 0, NULL, 0, 0, NULL, &hk, &disp) == 0 &&
          hk != NULL && disp == REG_CREATED_NEW_KEY, "create sam0");
    CHECK(pSV(hk, L"v", 0, REG_DWORD, (const BYTE *)&disp, 4) == ERROR_ACCESS_DENIED, "no access through the sam0 handle");
    pClose(hk); hk = NULL;
    CHECK(pOK(hr, L"phantom_sam0", 0, KEY_READ, &hk) == 0 && hk != NULL, "phantom_sam0 exists");
    pClose(hk);
    CHECK(pDK(hr, L"phantom_sam0", 0, 0) == 0, "delete phantom_sam0");

    /* RegOpenKeyExW sam=0 & ACCESS_SYSTEM_SECURITY -> ERROR_ACCESS_DENIED */
    hk = NULL;
    CHECK(pOK(hr, L"vol", 0, 0, &hk) == ERROR_ACCESS_DENIED && hk == NULL, "open sam0");
    CHECK(pOK(hr, L"vol", 0, ACCESS_SYSTEM_SECURITY, &hk) == ERROR_ACCESS_DENIED && hk == NULL, "open syssec");

    /* RegSetValueExW / RegDeleteKeyExW nonzero Reserved -> ERROR_INVALID_PARAMETER */
    DWORD v = 1;
    CHECK(pSV(hr, L"r", 1, REG_DWORD, (const BYTE *)&v, 4) == ERROR_INVALID_PARAMETER, "set reserved1");
    CHECK(pCK(hr, L"k4", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0, "create k4");
    pClose(hk);
    CHECK(pDK(hr, L"k4", 0, 1) == ERROR_INVALID_PARAMETER, "delkey reserved1");
    CHECK(pDK(hr, L"k4", 0, 0) == 0, "k4 still existed after reserved1");

    /* RegQueryValueExW missing / RegEnumValueW end zero *lpType */
    DWORD type = 0xDEADBEEFu, cb = 16; BYTE buf[16];
    CHECK(pQV(hr, L"missing", NULL, &type, buf, &cb) == ERROR_FILE_NOT_FOUND && type == 0 && cb == 16,
          "query missing type=0x%lx cb=%lu", (unsigned long)type, (unsigned long)cb);
    WCHAR nm[32]; DWORD cch = 32; type = 0xDEADBEEFu; cb = 16;
    CHECK(pEV(hr, 0, nm, &cch, NULL, &type, buf, &cb) == ERROR_NO_MORE_ITEMS && type == 0 && cb == 16,
          "enum end type=0x%lx cb=%lu", (unsigned long)type, (unsigned long)cb);

    /* KnownDLLs registry key omits kernel32 (matches Win11 26100) */
    HKEY hkd = NULL;
    if (pOK(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs", 0, KEY_READ, &hkd) == 0 && hkd) {
        WCHAR kv[64]; DWORD ksz = sizeof(kv), kty = 0;
        CHECK(pQV(hkd, L"kernel32", NULL, &kty, (BYTE *)kv, &ksz) == ERROR_FILE_NOT_FOUND,
              "KnownDLLs should not contain kernel32 value");
        pClose(hkd);
    }

    pClose(hv);
    pClose(hr);
    pDT(HKEY_CURRENT_USER, root);
}

static void test_process(const WCHAR *dir)
{
    WCHAR txt[MAX_PATH], emp[MAX_PATH], self[MAX_PATH], cmd[MAX_PATH + 32];
    swprintf(txt, MAX_PATH, L"%ls\\text.exe", dir);
    swprintf(emp, MAX_PATH, L"%ls\\empty.exe", dir);
    put_file(txt, "hello world", 11);
    put_file(emp, "", 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self);

    STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    CHECK(!CreateProcessW(txt, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi) &&
          GetLastError() == ERROR_EXE_MACHINE_TYPE_MISMATCH,
          "text.exe gle=%lu", (unsigned long)GetLastError());
    CHECK(!CreateProcessW(emp, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi) &&
          GetLastError() == ERROR_BAD_EXE_FORMAT,
          "empty.exe gle=%lu", (unsigned long)GetLastError());
    CHECK(!CreateProcessW(self, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, NULL, NULL, &si, &pi) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "ext_flag plain si gle=%lu", (unsigned long)GetLastError());

    DeleteFileW(txt);
    DeleteFileW(emp);
}

static void test_winsock(void)
{
    typedef int (WINAPI *fn_WSAStartup)(WORD, LPWSADATA);
    typedef int (WINAPI *fn_WSACleanup)(void);
    typedef int (WINAPI *fn_WSAGetLastError)(void);
    typedef SOCKET (WINAPI *fn_socket)(int, int, int);
    typedef int (WINAPI *fn_closesocket)(SOCKET);
    typedef int (WINAPI *fn_bind)(SOCKET, const struct sockaddr *, int);
    typedef int (WINAPI *fn_listen)(SOCKET, int);
    typedef SOCKET (WINAPI *fn_accept)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *fn_connect)(SOCKET, const struct sockaddr *, int);
    typedef int (WINAPI *fn_getname)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *fn_select)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
    typedef int (WINAPI *fn_setsockopt)(SOCKET, int, int, const char *, int);
#define WS(T, N) T p##N = (T)gpa("ws2_32.dll", #N)
    WS(fn_WSAStartup, WSAStartup); WS(fn_WSACleanup, WSACleanup); WS(fn_WSAGetLastError, WSAGetLastError);
    WS(fn_socket, socket); WS(fn_closesocket, closesocket); WS(fn_bind, bind); WS(fn_listen, listen);
    WS(fn_accept, accept); WS(fn_connect, connect); WS(fn_getname, getsockname); WS(fn_getname, getpeername);
    WS(fn_select, select); WS(fn_setsockopt, setsockopt);
#undef WS
    CHECK(pWSAStartup && pWSACleanup && pWSAGetLastError && psocket && pclosesocket && pbind && plisten &&
          paccept && pconnect && pgetsockname && pgetpeername && pselect && psetsockopt, "ws2 fns");
    if (!pWSAStartup || !pclosesocket || !pWSAGetLastError) return;

    /* Pre-WSAStartup closesocket(INVALID_SOCKET) -> WSAENOTSOCK */
    CHECK(pclosesocket(INVALID_SOCKET) == SOCKET_ERROR && pWSAGetLastError() == WSAENOTSOCK,
          "pre-startup closesocket(INVALID) err=%d", pWSAGetLastError());

    WSADATA wd;
    CHECK(pWSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* setsockopt negative optlen on TCP: x64 WSAENOBUFS, x86 WSAEFAULT */
    SOCKET s = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "tcp sock");
    int one = 1;
    int expected_neg = sizeof(void *) == 8 ? WSAENOBUFS : WSAEFAULT;
    CHECK(psetsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, -1) == SOCKET_ERROR &&
          pWSAGetLastError() == expected_neg,
          "setsockopt neg len err=%d want=%d", pWSAGetLastError(), expected_neg);

    /* bind AF mismatch -> WSAEAFNOSUPPORT */
    struct sockaddr_in a; memset(&a, 0, sizeof(a));
    a.sin_family = 23 /* AF_INET6 */;
    ((BYTE *)&a.sin_addr)[0] = 127; ((BYTE *)&a.sin_addr)[3] = 1;
    CHECK(pbind(s, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR && pWSAGetLastError() == WSAEAFNOSUPPORT,
          "bind af_mismatch err=%d", pWSAGetLastError());

    /* listen / connect / accept / getpeername / select clear WSALastError on success */
    a.sin_family = AF_INET; a.sin_port = 0;
    CHECK(pbind(s, (struct sockaddr *)&a, sizeof(a)) == 0, "bind ok");
    int len = sizeof(a);
    CHECK(pgetsockname(s, (struct sockaddr *)&a, &len) == 0, "getsockname");
    SetLastError(0xCAFEBABEu);
    CHECK(plisten(s, 0) == 0 && pWSAGetLastError() == 0, "listen clears gle=%d", pWSAGetLastError());

    SOCKET c = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SetLastError(0xCAFEBABEu);
    CHECK(pconnect(c, (struct sockaddr *)&a, sizeof(a)) == 0 && pWSAGetLastError() == 0,
          "connect clears gle=%d", pWSAGetLastError());

    fd_set rs; FD_ZERO(&rs); FD_SET(s, &rs);
    struct timeval tv = { 2, 0 };
    SetLastError(0xCAFEBABEu);
    CHECK(pselect(0, &rs, NULL, NULL, &tv) == 1 && pWSAGetLastError() == 0,
          "select clears gle=%d", pWSAGetLastError());

    struct sockaddr_in pa; len = sizeof(pa);
    SetLastError(0xCAFEBABEu);
    SOCKET acc = paccept(s, (struct sockaddr *)&pa, &len);
    CHECK(acc != INVALID_SOCKET && pWSAGetLastError() == 0, "accept clears gle=%d", pWSAGetLastError());

    len = sizeof(pa);
    SetLastError(0xCAFEBABEu);
    CHECK(pgetpeername(c, (struct sockaddr *)&pa, &len) == 0 && pWSAGetLastError() == 0,
          "getpeername clears gle=%d", pWSAGetLastError());

    /* UDP connect(AF_UNSPEC): non-zero addr fails with WSAEAFNOSUPPORT; all-zero disconnects */
    SOCKET u = psocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SetLastError(0xCAFEBABEu);
    CHECK(pconnect(u, (struct sockaddr *)&a, sizeof(a)) == 0 && pWSAGetLastError() == 0, "udp connect");
    struct sockaddr_in unspec = a;
    unspec.sin_family = AF_UNSPEC;
    CHECK(pconnect(u, (struct sockaddr *)&unspec, sizeof(unspec)) == SOCKET_ERROR &&
          pWSAGetLastError() == WSAEAFNOSUPPORT,
          "udp connect AF_UNSPEC nonzero err=%d", pWSAGetLastError());
    len = sizeof(pa);
    CHECK(pgetpeername(u, (struct sockaddr *)&pa, &len) == 0, "udp still connected");
    memset(&unspec, 0, sizeof(unspec));
    CHECK(pconnect(u, (struct sockaddr *)&unspec, sizeof(unspec)) == 0 && pWSAGetLastError() == 0,
          "udp disconnect AF_UNSPEC all-zero");
    len = sizeof(pa);
    CHECK(pgetpeername(u, (struct sockaddr *)&pa, &len) == SOCKET_ERROR && pWSAGetLastError() == WSAENOTCONN,
          "udp disconnected");

    pclosesocket(u);
    pclosesocket(acc);
    pclosesocket(c);
    pclosesocket(s);
    pWSACleanup();
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 1) return 0;
    DWORD pid = GetCurrentProcessId();
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    size_t tl = wcslen(tmp);
    if (tl > 0 && tmp[tl - 1] == L'\\') tmp[tl - 1] = 0;
    swprintf(dir, MAX_PATH, L"%ls\\tt_w956_%lu", tmp, (unsigned long)pid);
    CreateDirectoryW(dir, NULL);

    test_pipes(pid);
    test_files(dir);
    test_registry();
    test_process(dir);
    test_winsock();

    RemoveDirectoryW(dir);
    if (g_fail) {
        printf("WAVE_956 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_956 OK\n");
    return 0;
}
