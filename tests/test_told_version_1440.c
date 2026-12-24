/* The Windows version a program is told. Without a manifest: 6.2.9200 by GetVersionEx, GetVersion and VerifyVersionInfo and 6.2 as
 * the file version of Windows' own files, everything else 10.0, as recorded on Windows 11 26100 (own-tests presentation.c:323,
 * :326, wave_1372:157, :158, wave_906.c:374, wave_1374b:280; RUN18 CE b6). test_told_version10_1440.exe is the same program with a
 * manifest that names Windows 10: 10.0.26100 everywhere. */
#include <windows.h>
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void file_version(const WCHAR *file, DWORD want)
{
    static BYTE data[8192];
    VS_FIXEDFILEINFO *f = NULL;
    UINT n = 0;
    CHECK(GetFileVersionInfoW(file, 0, sizeof data, data) && VerQueryValueW(data, L"\\", (void **)&f, &n) && n == sizeof *f);
    if (!f) return;
    CHECK(f->dwFileVersionMS == want && HIWORD(f->dwFileVersionLS) == 26100);
    CHECK(f->dwProductVersionMS == MAKELONG(0, 10) && f->dwProductVersionLS == f->dwFileVersionLS);
    char name[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, file, -1, name, MAX_PATH, NULL, NULL);
    CHECK(GetFileVersionInfoA(name, 0, sizeof data, data) && VerQueryValueA(data, "\\", (void **)&f, &n) && f->dwFileVersionMS == want);
}
int main(int argc, char **argv)
{
    const BOOL ten = argc > 1 && !strcmp(argv[1], "10");
    const DWORD maj = ten ? 10 : 6, min = ten ? 0 : 2, build = ten ? 26100 : 9200;
    static OSVERSIONINFOEXA a;
    static OSVERSIONINFOEXW w, r;
    a.dwOSVersionInfoSize = sizeof a;
    w.dwOSVersionInfoSize = r.dwOSVersionInfoSize = sizeof w;
    CHECK(GetVersionExA((OSVERSIONINFOA *)&a) && a.dwMajorVersion == maj && a.dwMinorVersion == min && a.dwBuildNumber == build && a.dwPlatformId == 2);
    CHECK(GetVersionExW((OSVERSIONINFOW *)&w) && w.dwMajorVersion == maj && w.dwMinorVersion == min && w.dwBuildNumber == build && w.dwPlatformId == 2);
    CHECK(GetVersion() == (build << 16 | min << 8 | maj));

    a.dwMajorVersion = 10; a.dwMinorVersion = 0;
    const DWORDLONG ge = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL);
    SetLastError(0);
    CHECK(!VerifyVersionInfoA(&a, VER_MAJORVERSION | VER_MINORVERSION, ge) == !ten && GetLastError() == (ten ? 0 : ERROR_OLD_WIN_VERSION));

    /* ntdll, the PEB and the shared page: the real version for everybody */
    LONG (NTAPI *rgv)(OSVERSIONINFOEXW *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    CHECK(rgv(&r) == 0 && r.dwMajorVersion == 10 && r.dwMinorVersion == 0 && r.dwBuildNumber == 26100);
#ifdef _WIN64
    const BYTE *os = (const BYTE *)__readgsqword(0x60) + 0x118;
#else
    const BYTE *os = (const BYTE *)__readfsdword(0x30) + 0xA4;
#endif
    CHECK(*(const DWORD *)os == 10 && *(const DWORD *)(os + 4) == 0 && *(const WORD *)(os + 8) == 26100);
    CHECK(*(const DWORD *)0x7FFE026C == 10 && *(const DWORD *)0x7FFE0270 == 0);

    file_version(L"C:\\Windows\\System32\\kernel32.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\ntdll.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\user32.dll", MAKELONG(min, maj));
    printf(fails ? "TOLD VERSION FAILED\n" : "TOLD VERSION OK\n");
    return fails != 0;
}
