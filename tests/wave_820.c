/* Wave 820 regression test: last-error rules as Windows 10.0.26100's oracle records them (SID and SDDL converters,
 * device opens, SetFilePointer, WinHTTP dates, CommandLineToArgvW, DestroyWindow, XInput, GDI under WOW64,
 * SM_MEDIACENTER) and Wow64GetThreadContext on a new suspended 32-bit child. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <winhttp.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
/* e returns r and leaves the error code err (0xdeadbeef: untouched) */
#define CHECK_ERR(e, r, err) do { SetLastError(0xdeadbeef); CHECK((e) == (r)); if (GetLastError() != (DWORD)(err)) { fprintf(stderr, "FAIL line %d: %s: error %#lx, want %#lx\n", __LINE__, #e, GetLastError(), (DWORD)(err)); fails++; } } while (0)
#ifdef _WIN64
#define WIN32K_ERR(e) (e)   /* a 64-bit process sees win32k's error */
#else
#define WIN32K_ERR(e) 0xdeadbeef   /* WOW64 leaves it alone */
#endif

static void test_sid_sddl(void)
{
    SID_IDENTIFIER_AUTHORITY wa = { SECURITY_WORLD_SID_AUTHORITY };
    PSID world = NULL;
    CHECK(AllocateAndInitializeSid(&wa, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world));
    CHECK_ERR(GetLengthSid(world), 12u, 0);
    WCHAR *s = NULL; char *a = NULL;
    CHECK_ERR(ConvertSidToStringSidW(world, &s), TRUE, 0);
    CHECK(s && !wcscmp(s, L"S-1-1-0"));
    LocalFree(s);
    CHECK_ERR(ConvertSidToStringSidA(world, &a), TRUE, 0);
    CHECK(a && !strcmp(a, "S-1-1-0"));
    LocalFree(a);
    CHECK_ERR(ConvertSidToStringSidW(NULL, &s), FALSE, ERROR_INVALID_PARAMETER);
    PSID out = NULL;
    CHECK_ERR(ConvertStringSidToSidW(L"WD", &out), TRUE, 0);
    CHECK(out && EqualSid(out, world));
    LocalFree(out);
    CHECK_ERR(ConvertStringSidToSidW(L"S-1-bogus", &out), FALSE, ERROR_INVALID_SID);
    FreeSid(world);

    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK_ERR(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WDG:WDD:(A;;GR;;;WD)", SDDL_REVISION_1, &sd, NULL), TRUE, 0);
    WCHAR *back = NULL;
    CHECK_ERR(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &back, NULL), TRUE, 0);
    CHECK(back && wcsstr(back, L"D:"));
    LocalFree(back); LocalFree(sd); sd = NULL;
    CHECK_ERR(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"", SDDL_REVISION_1, &sd, NULL), TRUE, 0);
    LocalFree(sd); sd = NULL;
    CHECK_ERR(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"NOT_A_VALID_SDDL", SDDL_REVISION_1, &sd, NULL), FALSE, ERROR_INVALID_PARAMETER);
    CHECK_ERR(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", 99, &sd, NULL), FALSE, ERROR_UNKNOWN_REVISION);
}

static void test_files(void)
{
    /* a device open reports success as 0, as a file open does */
    HANDLE h;
    SetLastError(0xdeadbeef);
    h = CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == 0);
    CloseHandle(h);
    SetLastError(0xdeadbeef);
    h = CreateFileW(L"NUL", GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == 0);
    CloseHandle(h);
    CHECK_ERR(CreateFileW(L"\\\\.\\NoSuchDevice820", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL), INVALID_HANDLE_VALUE, ERROR_FILE_NOT_FOUND);

    /* SetFilePointer clears the error only where its result is INVALID_SET_FILE_POINTER */
    WCHAR dir[MAX_PATH], name[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) && GetTempFileNameW(dir, L"w82", 0, name));
    h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_ERR(SetFilePointer(h, 12, NULL, FILE_BEGIN), 12u, 0xdeadbeef);
    LONG hi = 0;
    CHECK_ERR(SetFilePointer(h, (LONG)0xFFFFFFFF, &hi, FILE_BEGIN), INVALID_SET_FILE_POINTER, 0);
    CHECK(hi == 0);
    CHECK_ERR(SetFilePointer(h, -100, NULL, FILE_BEGIN), INVALID_SET_FILE_POINTER, ERROR_NEGATIVE_SEEK);
    CHECK_ERR(SetFilePointer(h, 0, NULL, 7), INVALID_SET_FILE_POINTER, ERROR_INVALID_PARAMETER);
    CloseHandle(h);
}

static void test_winhttp_cmdline(void)
{
    SYSTEMTIME st = { 2025, 6, 0, 15, 10, 20, 30, 0 }, back;
    WCHAR buf[WINHTTP_TIME_FORMAT_BUFSIZE / sizeof(WCHAR)];
    CHECK_ERR(WinHttpTimeFromSystemTime(&st, buf), TRUE, 0);
    memset(&back, 0, sizeof back);
    CHECK_ERR(WinHttpTimeToSystemTime(buf, &back), TRUE, 0);
    CHECK(back.wYear == 2025 && back.wMonth == 6 && back.wDay == 15 && back.wHour == 10 && back.wSecond == 30);
    CHECK_ERR(WinHttpTimeFromSystemTime(NULL, buf), FALSE, ERROR_INVALID_PARAMETER);
    CHECK_ERR(WinHttpTimeToSystemTime(L"not a date", &back), FALSE, ERROR_INVALID_PARAMETER);

    int n = -1;
    WCHAR **av;
    SetLastError(0xdeadbeef);
    av = CommandLineToArgvW(L"prog \"a b\" c", &n);
    CHECK(av && n == 3 && !wcscmp(av[1], L"a b") && GetLastError() == 0);
    LocalFree(av);
    SetLastError(0xdeadbeef);
    av = CommandLineToArgvW(L"", &n);
    CHECK(av && n == 1 && GetLastError() == 0);
    LocalFree(av);
    CHECK_ERR(CommandLineToArgvW(L"prog", NULL), NULL, ERROR_INVALID_PARAMETER);
}

static void test_user_gdi(void)
{
    WNDCLASSA wc = { .lpfnWndProc = DefWindowProcA, .hInstance = GetModuleHandleA(NULL), .lpszClassName = "W820" };
    CHECK(RegisterClassA(&wc));
    /* a top-level window's DestroyWindow clears the error, a child's leaves it */
    HWND top = CreateWindowExA(0, "W820", "", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HWND child = top ? CreateWindowExA(0, "W820", "", WS_CHILD, 0, 0, 10, 10, top, NULL, wc.hInstance, NULL) : NULL;
    CHECK(top && child);
    CHECK_ERR(DestroyWindow(child), TRUE, 0xdeadbeef);
    CHECK_ERR(DestroyWindow(top), TRUE, 0);
    CHECK_ERR(DestroyWindow(top), FALSE, ERROR_INVALID_WINDOW_HANDLE);

    CHECK_ERR(GetSystemMetrics(SM_MEDIACENTER), 0, ERROR_FILE_NOT_FOUND);
    CHECK_ERR(GetSystemMetrics(SM_TABLETPC), 0, 0xdeadbeef);

    RECT r;
    HRGN a = CreateRectRgn(0, 0, 10, 10);
    CHECK_ERR(GetClipBox(NULL, &r), 0, WIN32K_ERR(ERROR_INVALID_HANDLE));
    CHECK_ERR(GetRegionData(NULL, 0, NULL), 0u, WIN32K_ERR(ERROR_INVALID_HANDLE));
    CHECK_ERR(CombineRgn(NULL, a, a, RGN_OR), 0, WIN32K_ERR(ERROR_INVALID_HANDLE));
    CHECK_ERR(CombineRgn(a, a, a, 99), 0, WIN32K_ERR(ERROR_INVALID_PARAMETER));
    CHECK_ERR(PtInRegion(NULL, 1, 1), FALSE, WIN32K_ERR(ERROR_INVALID_HANDLE));
    CHECK_ERR(PtInRegion(a, 1, 1), TRUE, 0xdeadbeef);
    HDC dc = CreateCompatibleDC(NULL);
    CHECK_ERR(CreateCompatibleBitmap(dc, -1, 1), NULL, WIN32K_ERR(ERROR_INVALID_PARAMETER));
    DeleteDC(dc);
    DeleteObject(a);
}

static void test_xinput(void)
{
    XINPUT_STATE st;
    CHECK_ERR(XInputGetState(4, &st), (DWORD)ERROR_BAD_ARGUMENTS, 0xdeadbeef);
    CHECK_ERR(XInputGetState(0, NULL), (DWORD)ERROR_BAD_ARGUMENTS, 0xdeadbeef);
    for (DWORD i = 0; i < 4; i++) {   /* an empty slot (a pad may be plugged in on a developer's machine) */
        SetLastError(0xdeadbeef);
        DWORD r = XInputGetState(i, &st);
        if (r == ERROR_DEVICE_NOT_CONNECTED) CHECK(GetLastError() == 0);
        else CHECK(r == ERROR_SUCCESS);
    }
}

#ifdef _WIN64
/* Wow64GetThreadContext on the primary thread of a 32-bit child that was just created suspended (bug: the context
 * was read before the child published it: ERROR_ACCESS_DENIED). Skipped when there is no 32-bit runtime. */
static void test_wow64_context(void)
{
    WCHAR win[MAX_PATH], path[MAX_PATH];
    GetWindowsDirectoryW(win, MAX_PATH);
    swprintf(path, MAX_PATH, L"%ls\\SysWOW64\\cmd.exe", win);
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        printf("wow64 context: no 32-bit runtime (%lu), skipped\n", GetLastError());
        return;
    }
    BOOL wow = FALSE;
    CHECK(IsWow64Process(pi.hProcess, &wow) && wow);
    WOW64_CONTEXT wc;
    memset(&wc, 0, sizeof wc);
    wc.ContextFlags = WOW64_CONTEXT_CONTROL;
    CHECK_ERR(Wow64GetThreadContext(pi.hThread, &wc), TRUE, 0xdeadbeef);
    CHECK(wc.SegCs == 0x23 && wc.Eip);
    TerminateProcess(pi.hProcess, 7);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    /* a 64-bit thread is no WOW64 thread */
    memset(&wc, 0, sizeof wc);
    wc.ContextFlags = WOW64_CONTEXT_CONTROL;
    HANDLE self;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self, 0, FALSE, DUPLICATE_SAME_ACCESS));
    SetLastError(0xdeadbeef);
    CHECK(!Wow64GetThreadContext(self, &wc));
    CloseHandle(self);
}
#endif

int main(void)
{
    test_sid_sddl();
    test_files();
    test_winhttp_cmdline();
    test_user_gdi();
    test_xinput();
#ifdef _WIN64
    test_wow64_context();
#endif
    if (fails) { printf("wave_820: %d failure(s)\n", fails); return 1; }
    printf("WAVE_820 OK\n");
    return 0;
}
