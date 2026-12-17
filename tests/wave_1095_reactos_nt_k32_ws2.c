/* wave_1095: ReactOS apitest diffs against live Windows 11 26100 (advapi32, kernel32, ntdll, ws2_32):
 * DuplicateTokenEx primary level/ModifiedId, RegQueryInfoKey cbSd on failure, RegQueryValueExW failure
 * outputs, FindFirstFile "\\\\" / "." / devices, MultiByteToWideChar partial surrogate, SetCurrentDirectory
 * case, x64 OA misalignment, RtlCopyMappedMemory/RtlDetermineDosPathNameType_U raising, UNC "..",
 * RtlGetFullPathName_U zero tail, RtlGetLengthWithoutLastFullDosOrNtPathElement, RtlGetLongestNtPathLength,
 * RtlIsNameLegalDOS8Dot3 upcase, bind to the broadcast address, WSAStartup data and version. */
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static jmp_buf g_jmp;
static volatile LONG g_catch;
static volatile DWORD g_code;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep)
{
    if (!g_catch) return EXCEPTION_CONTINUE_SEARCH;
    g_code = ep->ExceptionRecord->ExceptionCode;
    g_catch = 0;
    longjmp(g_jmp, 1);
}

static HMODULE nt;
#define NTFN(name) ((void *)GetProcAddress(nt, name))

static void token(void)
{
    HANDLE t, d;
    TOKEN_STATISTICS a, b;
    DWORD n;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t));
    CHECK(DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &d));
    CHECK(GetTokenInformation(t, TokenStatistics, &a, sizeof a, &n));
    CHECK(GetTokenInformation(d, TokenStatistics, &b, sizeof b, &n));
    CHECK(b.TokenType == TokenPrimary && b.ImpersonationLevel == SecurityImpersonation);
    CHECK(!memcmp(&a.ModifiedId, &b.ModifiedId, sizeof a.ModifiedId));
    CHECK(memcmp(&a.TokenId, &b.TokenId, sizeof a.TokenId));
    CloseHandle(d);
    CloseHandle(t);
}

static void registry(void)
{
    HKEY k, rc;
    DWORD type, size, sd;
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1095", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1095", 0, READ_CONTROL, &rc));
    sd = 0x55555555;
    CHECK(RegQueryInfoKeyW(rc, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &sd, NULL) == ERROR_ACCESS_DENIED);
    CHECK(sd == 0);
    RegCloseKey(rc);

    type = size = 666;
    CHECK(RegQueryValueExW((HKEY)-4, L"nope", NULL, &type, NULL, &size) == ERROR_INVALID_HANDLE);
    CHECK(type == REG_NONE && size == 0);
    type = size = 666;
    CHECK(RegQueryValueExW(k, L"nope", NULL, &type, NULL, &size) == ERROR_FILE_NOT_FOUND);
    CHECK(type == REG_NONE && size == 0);
    type = size = 666;
    CHECK(RegQueryValueExW(k, NULL, NULL, &type, NULL, &size) == ERROR_FILE_NOT_FOUND);
    CHECK(type == REG_NONE && size == 0);
    type = size = 666;
    CHECK(RegQueryValueExW(NULL, L"nope", NULL, &type, NULL, &size) == ERROR_INVALID_HANDLE);
    CHECK(type == 666 && size == 666);   /* a NULL handle: untouched */
    DWORD reserved = 3;
    type = size = 666;
    CHECK(RegQueryValueExW(k, L"nope", &reserved, &type, NULL, &size) == ERROR_INVALID_PARAMETER);
    CHECK(type == 666 && size == 666);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1095");
    RegCloseKey(k);
}

static void find_files(const WCHAR *windir)
{
    WIN32_FIND_DATAW fd;
    WCHAR old[MAX_PATH], p[MAX_PATH + 8];
    HANDLE h;
    GetCurrentDirectoryW(MAX_PATH, old);

    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileW(L"\\\\", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("\\\\", (WIN32_FIND_DATAA *)&fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);

    CHECK(SetCurrentDirectoryW(L"C:\\"));
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileW(L".", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileW(L"..", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileW(L"C:.", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    CHECK(SetCurrentDirectoryW(windir));
    h = FindFirstFileW(L".", &fd);   /* not a root: the directory itself */
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    h = FindFirstFileW(L"C:.", &fd);   /* drive-relative: the current directory of C: */
    CHECK(h != INVALID_HANDLE_VALUE && !lstrcmpiW(fd.cFileName, wcsrchr(windir, '\\') + 1));
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    swprintf(p, MAX_PATH + 8, L"%ls\\nul", windir);
    h = FindFirstFileW(p, &fd);
    CHECK(h == (HANDLE)1);
    CHECK(!lstrcmpiW(fd.cFileName, L"nul"));
    SetLastError(0xdeadbeef);
    CHECK(!FindNextFileW(h, &fd) && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(h));
    SetCurrentDirectoryW(old);
}

static void mb2wc(void)
{
    WCHAR b[1] = { 0x7F7F };
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xF0\x9F\x8D\xB7", 4, b, 1) == 0);
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && b[0] == 0xD83C);
    b[0] = 0x7F7F;
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xF0\x9F\x8D\xBA", 4, b, 1) == 0 && b[0] == 0xD83C);
    WCHAR two[2];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xF0\x9F\x8D\xBA", 4, two, 2) == 2 && two[0] == 0xD83C && two[1] == 0xDF7A);
}

static void curdir(const WCHAR *windir)
{
    WCHAR old[MAX_PATH], b[MAX_PATH];
    char a[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, old);
    CHECK(SetCurrentDirectoryW(L"C:\\"));
    CHECK(SetCurrentDirectoryW(L"c:\\"));   /* the same directory: still as given (Win11 26100) */
    CHECK(GetCurrentDirectoryW(MAX_PATH, b) == 3 && !wcscmp(b, L"c:\\"));
    CHECK(SetCurrentDirectoryW(windir));
    CHECK(SetCurrentDirectoryW(L"c:\\"));   /* another one: as given */
    CHECK(GetCurrentDirectoryW(MAX_PATH, b) == 3 && !wcscmp(b, L"c:\\"));
    CHECK(SetCurrentDirectoryW(windir));
    CHECK(SetCurrentDirectoryA("c:\\"));
    CHECK(GetCurrentDirectoryA(MAX_PATH, a) == 3 && !strcmp(a, "c:\\"));
    SetCurrentDirectoryW(old);
}

static void misaligned(void)
{
#ifdef _WIN64
    NTSTATUS (WINAPI *create)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = NTFN("NtCreateFile");
    NTSTATUS (WINAPI *openkey)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *) = NTFN("NtOpenKey");
    HANDLE h = (HANDLE)0x1234;
    IO_STATUS_BLOCK io;
    CHECK(create(&h, GENERIC_READ, (OBJECT_ATTRIBUTES *)(ULONG_PTR)0xCCCCCCCCCCCCCCCFull, &io, NULL, 0, FILE_SHARE_READ, FILE_OPEN, 0, NULL, 0) == (NTSTATUS)0x80000002);
    static __attribute__((aligned(8))) char raw[64];
    UNICODE_STRING name = { 8, 8, (WCHAR *)(raw + 1) };   /* odd buffer */
    OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &name, .Attributes = OBJ_CASE_INSENSITIVE };
    CHECK(openkey(&h, KEY_READ, &oa) == (NTSTATUS)0x80000002);
    CHECK(create(&h, GENERIC_READ, &oa, &io, NULL, 0, FILE_SHARE_READ, FILE_OPEN, 0, NULL, 0) == (NTSTATUS)0x80000002);
#endif
}

static void raising(void)
{
    void (WINAPI *copy)(void *, const void *, SIZE_T) = NTFN("RtlCopyMappedMemory");
    ULONG (WINAPI *type)(const WCHAR *) = NTFN("RtlDetermineDosPathNameType_U");
    char s[4] = "abc", d[4] = "";
    if (copy) {
        copy(d, s, 4);
        CHECK(!strcmp(d, "abc"));
        g_code = 0;
        if (!setjmp(g_jmp)) { g_catch = 1; copy(NULL, NULL, 1); g_catch = 0; }
        CHECK(g_code == EXCEPTION_ACCESS_VIOLATION);
    } else CHECK(!"RtlCopyMappedMemory");
    g_code = 0;
    if (!setjmp(g_jmp)) { g_catch = 1; type(NULL); g_catch = 0; }
    CHECK(g_code == EXCEPTION_ACCESS_VIOLATION);
    CHECK(type(L"C:\\x") == 2 /* RtlPathTypeDriveAbsolute */);
}

static void rtl_paths(void)
{
    ULONG (WINAPI *full)(const WCHAR *, ULONG, WCHAR *, WCHAR **) = NTFN("RtlGetFullPathName_U");
    BOOLEAN (WINAPI *to_nt)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *) = NTFN("RtlDosPathNameToNtPathName_U");
    NTSTATUS (WINAPI *without)(ULONG, const UNICODE_STRING *, ULONG *) = NTFN("RtlGetLengthWithoutLastFullDosOrNtPathElement");
    ULONG (WINAPI *longest)(void) = NTFN("RtlGetLongestNtPathLength");
    static const struct { const WCHAR *in, *out; } unc[] = {
        { L"\\\\foo\\..", L"\\??\\UNC\\foo\\" }, { L"\\\\f\\b\\..", L"\\??\\UNC\\f\\b" }, { L"//..", L"\\??\\UNC\\" },
    };
    for (int i = 0; i < 3; i++) {
        UNICODE_STRING u;
        CHECK(to_nt(unc[i].in, &u, NULL, NULL));
        CHECK(u.Length == wcslen(unc[i].out) * 2 && !memcmp(u.Buffer, unc[i].out, u.Length));
        RtlFreeUnicodeString(&u);
    }

    WCHAR b[32];
    memset(b, 0xAA, sizeof b);
    ULONG r = full(L"C:\\abc", sizeof b, b, NULL);
    CHECK(r == 12 && !wcscmp(b, L"C:\\abc"));
    int clean = 1;
    for (size_t i = r + 2; i < sizeof b; i++) if (((BYTE *)b)[i]) clean = 0;
    CHECK(clean);   /* the rest of the buffer is zeroed */

    static const struct { const WCHAR *p; ULONG len; NTSTATUS st; } v[] = {
        { L"", 0, 0 }, { L"C", 0, 0xC000000D }, { L"C:", 0, 0xC000000D }, { L"C:\\", 0, 0 }, { L"C:\\test\\a\\", 8, 0 },
        { L"C://test\\\\", 3, 0 }, { L"C://test//a//", 9, 0 }, { L"\\\\?\\C:", 0, 0xC000000D }, { L"\\\\?\\C:\\", 4, 0 },
        { L"\\\\?\\CCC\\", 0, 0xC000000D }, { L"\\??\\UNC\\Mytest", 8, 0 }, { L"\\SystemRoot\\", 0, 0 },
        { L"\\SystemRoot\\ntdll.dll", 12, 0 }, { L"this\\doesnt\\work", 0, 0xC000000D }, { L"CON", 0, 0xC000000D },
        { L":", 0, 0xC000000D }, { L"\\\\", 0, 0 },
    };
    for (size_t i = 0; i < sizeof v / sizeof *v; i++) {
        UNICODE_STRING u;
        ULONG len = 0xdead;
        RtlInitUnicodeString(&u, v[i].p);
        NTSTATUS st = without(0, &u, &len);
        if (st != v[i].st || (!st && len != v[i].len)) { printf("FAIL without %d: st %lx len %lu\n", (int)i, (unsigned long)st, (unsigned long)len); fails++; }
    }
    CHECK(longest() == 269);
}

static void dos83(void)
{
    BOOLEAN (WINAPI *legal)(const UNICODE_STRING *, STRING *, BOOLEAN *) = NTFN("RtlIsNameLegalDOS8Dot3");
    if (GetOEMCP() != 437) return;   /* U+00AE best-fits to 'r' in OEM 437 */
    UNICODE_STRING u;
    char buf[13];
    STRING oem = { 0, sizeof buf, buf };
    BOOLEAN spaces = 0x55;
    memset(buf, 0x55, sizeof buf);
    RtlInitUnicodeString(&u, L"\x00ae");
    CHECK(legal(&u, &oem, &spaces) && !spaces && oem.Length == 1);
    CHECK(buf[0] == 'R' && buf[1] == 0x55);
}

static void winsock(void)
{
    WSADATA d;
    memset(&d, 0x55, sizeof d);
    WSASetLastError(123);
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0 && WSAGetLastError() == 0);
    CHECK(!strcmp(d.szDescription, "WinSock 2.0") && !strcmp(d.szSystemStatus, "Running"));
    CHECK((BYTE)d.szDescription[12] == 0x55 && (BYTE)d.szSystemStatus[8] == 0x55);   /* the rest stays */
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_BROADCAST;
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == 0);
    sa.sin_addr.s_addr = INADDR_BROADCAST;   /* already bound: WSAEINVAL comes first */
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    closesocket(s);
    WSACleanup();

    /* 1.1 then 2.2: the legacy functions stay while the 1.1 start lasts */
    CHECK(WSAStartup(MAKEWORD(1, 1), &d) == 0);
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0 && d.wVersion == MAKEWORD(2, 2));
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    WSACleanup();
    WSACleanup();
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0);   /* a fresh start: 2.2 alone */
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    WSACleanup();
}

int main(void)
{
    WCHAR windir[MAX_PATH];
    nt = GetModuleHandleA("ntdll.dll");
    AddVectoredExceptionHandler(1, veh);
    GetWindowsDirectoryW(windir, MAX_PATH);
    token();
    registry();
    find_files(windir);
    mb2wc();
    curdir(windir);
    misaligned();
    raising();
    rtl_paths();
    dos83();
    winsock();
    if (fails) { printf("wave_1095: %d failures\n", fails); return 1; }
    printf("WAVE_1095 OK\n");
    return 0;
}
