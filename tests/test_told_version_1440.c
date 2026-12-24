/* The Windows version a program is told, as recorded on Windows 11 26100, x64 = x86 (win-26100-q1440, run21 p37_sweep326, rows q1440.m.*, .h.*, .d.*;
 * own-tests presentation.c:323, :326, wave_1372:157, :158, wave_906.c:374, wave_1374b:280; RUN18 CE b6): GetVersion, GetVersionEx, VerifyVersionInfo and
 * the C runtime tell 6.2.9200, 6.3.9600 or 10.0.26100, GetFileVersionInfo the same major.minor for the files of Windows by full path;
 * everything else says 10.0.26100. Without an argument: this program has no manifest; "10": test_told_version10_1440.exe, whose
 * manifest names Windows 10; "cases": copies of the program with other manifests and PE headers. */
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void file_version(const WCHAR *file, DWORD want)
{
    static BYTE data[8192];
    VS_FIXEDFILEINFO *f = NULL;
    UINT n = 0;
    CHECK(GetFileVersionInfoW(file, 0, sizeof data, data) && VerQueryValueW(data, L"\\", (void **)&f, &n) && n == sizeof *f);
    if (!f) { printf("  %ls\n", file); return; }
    CHECK(f->dwFileVersionMS == want && HIWORD(f->dwFileVersionLS) == 26100);
    if (f->dwFileVersionMS != want) printf("  %ls: %u.%u\n", file, HIWORD(f->dwFileVersionMS), LOWORD(f->dwFileVersionMS));
    CHECK(f->dwProductVersionMS == MAKELONG(0, 10) && f->dwProductVersionLS == f->dwFileVersionLS);
    WCHAR *s = NULL;
    CHECK(VerQueryValueW(data, L"\\StringFileInfo\\040904B0\\FileVersion", (void **)&s, &n) && s && !wcsncmp(s, L"10.0.26100", 10));
    char name[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, file, -1, name, MAX_PATH, NULL, NULL);
    CHECK(GetFileVersionInfoA(name, 0, sizeof data, data) && VerQueryValueA(data, "\\", (void **)&f, &n) && f->dwFileVersionMS == want);
}
/* one VerifyVersionInfo and RtlVerifyVersionInfo, which knows the real version only */
static void verify(int line, DWORD major, DWORD minor, DWORD build, DWORD types, BYTE cond, BOOL want, BOOL rtl_want)
{
    LONG (NTAPI *rtl)(OSVERSIONINFOEXW *, ULONG, ULONGLONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlVerifyVersionInfo");
    OSVERSIONINFOEXW v = { .dwOSVersionInfoSize = sizeof v, .dwMajorVersion = major, .dwMinorVersion = minor, .dwBuildNumber = build };
    DWORDLONG mask = 0;
    for (DWORD bit = 1; bit <= VER_BUILDNUMBER; bit <<= 1) if (types & bit) mask = VerSetConditionMask(mask, bit, cond);
    SetLastError(0);
    const BOOL got = VerifyVersionInfoW(&v, types, mask);
    const DWORD err = GetLastError();
    if (got != want || err != (want ? 0 : ERROR_OLD_WIN_VERSION)) { printf("FAIL line %d: VerifyVersionInfo %d, error %lu\n", line, got, err); fails++; }
    const LONG st = rtl(&v, types, mask);
    if (st != (rtl_want ? 0 : (LONG)0xC0000059)) { printf("FAIL line %d: RtlVerifyVersionInfo %08lx\n", line, st); fails++; }
}
static void told(DWORD maj, DWORD min, DWORD build)
{
    static OSVERSIONINFOEXA a;
    static OSVERSIONINFOEXW w, r;
    a.dwOSVersionInfoSize = sizeof a;
    w.dwOSVersionInfoSize = r.dwOSVersionInfoSize = sizeof w;
    CHECK(GetVersionExA((OSVERSIONINFOA *)&a) && a.dwMajorVersion == maj && a.dwMinorVersion == min && a.dwBuildNumber == build && a.dwPlatformId == 2);
    CHECK(GetVersionExW((OSVERSIONINFOW *)&w) && w.dwMajorVersion == maj && w.dwMinorVersion == min && w.dwBuildNumber == build && w.dwPlatformId == 2);
    CHECK(GetVersion() == (build << 16 | min << 8 | maj));
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    const unsigned *winver = (void *)GetProcAddress(crt, "_winver"), *osver = (void *)GetProcAddress(crt, "_osver");
    CHECK(winver && osver && *winver == (maj << 8 | min) && *osver == build);

    const BOOL ten = maj == 10;
    a.dwMajorVersion = 10; a.dwMinorVersion = 0;
    const DWORDLONG ge = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL);
    SetLastError(0);
    CHECK(!VerifyVersionInfoA(&a, VER_MAJORVERSION | VER_MINORVERSION, ge) == !ten && GetLastError() == (ten ? 0 : ERROR_OLD_WIN_VERSION));
    const DWORD both = VER_MAJORVERSION | VER_MINORVERSION;
    verify(__LINE__, 0, 0, 22000, VER_BUILDNUMBER, VER_GREATER_EQUAL, ten, TRUE);
    verify(__LINE__, 0, 0, 9200, VER_BUILDNUMBER, VER_EQUAL, build == 9200, FALSE);
    verify(__LINE__, 0, 0, 9600, VER_BUILDNUMBER, VER_EQUAL, build == 9600, FALSE);
    verify(__LINE__, 0, 0, 26100, VER_BUILDNUMBER, VER_EQUAL, ten, TRUE);
    verify(__LINE__, 10, 0, 0, VER_MAJORVERSION, VER_GREATER_EQUAL, ten, TRUE);
    verify(__LINE__, 6, 0, 0, VER_MAJORVERSION, VER_EQUAL, !ten, FALSE);
    verify(__LINE__, 6, 1, 0, both, VER_EQUAL, FALSE, FALSE);
    verify(__LINE__, 6, 2, 0, both, VER_EQUAL, build == 9200, FALSE);
    verify(__LINE__, 6, 3, 0, both, VER_EQUAL, build == 9600, FALSE);
    verify(__LINE__, 6, 2, 0, both, VER_GREATER_EQUAL, TRUE, TRUE);
    verify(__LINE__, 6, 3, 0, both, VER_GREATER_EQUAL, build != 9200, TRUE);
    verify(__LINE__, 10, 0, 22000, both | VER_BUILDNUMBER, VER_GREATER_EQUAL, ten, TRUE);

    /* ntdll, the PEB and the shared page: the real version for everybody */
    LONG (NTAPI *rgv)(OSVERSIONINFOEXW *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    CHECK(rgv(&r) == 0 && r.dwMajorVersion == 10 && r.dwMinorVersion == 0 && r.dwBuildNumber == 26100);
    void (NTAPI *numbers)(DWORD *, DWORD *, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetNtVersionNumbers");
    DWORD n[3] = { 0 };
    numbers(&n[0], &n[1], &n[2]);
    CHECK(n[0] == 10 && n[1] == 0 && n[2] == (0xF0000000 | 26100));
#ifdef _WIN64
    const BYTE *os = (const BYTE *)__readgsqword(0x60) + 0x118;
#else
    const BYTE *os = (const BYTE *)__readfsdword(0x30) + 0xA4;
#endif
    CHECK(*(const DWORD *)os == 10 && *(const DWORD *)(os + 4) == 0 && *(const WORD *)(os + 8) == 26100);
    CHECK(*(const DWORD *)0x7FFE026C == 10 && *(const DWORD *)0x7FFE0270 == 0 && *(const DWORD *)0x7FFE0260 == 26100);
    char s[32] = "";
    DWORD len = sizeof s;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", RRF_RT_REG_SZ, NULL, s, &len) && !strcmp(s, "26100"));

    file_version(L"C:\\Windows\\System32\\kernel32.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\ntdll.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\user32.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\kernelbase.dll", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\System32\\notepad.exe", MAKELONG(min, maj));
    file_version(L"C:\\Windows\\explorer.exe", MAKELONG(min, maj));
    file_version(L"kernel32.dll", MAKELONG(0, 10));
}

#define OS(id) "<supportedOS Id=\"{" id "}\"/>"
#define COMPAT(inner) "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>" inner "</application></compatibility>"
#define VISTA OS("e2011457-1546-43c5-a5fe-008deee3d3f0")
#define WIN7 OS("35138b9a-5d96-4fbd-8e2d-a2440225f93a")
#define WIN8 OS("4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38")
#define WIN81 OS("1f676c76-80e1-4239-95bb-83d0f6d0da78")
#define WIN10 OS("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a")
#define TRUST "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>"
static const struct { const char *name, *manifest; WORD os_major, os_minor; const char *want, *context; } cases[] = {
    { "no manifest", NULL, 6, 0, "62", NULL },
    { "assembly only", "", 6, 0, "62", NULL },
    { "trustInfo only", TRUST, 6, 0, "62", NULL },
    { "empty compatibility", COMPAT(""), 6, 0, "62", NULL },
    { "unknown GUID", COMPAT(OS("11111111-2222-3333-4444-555555555555")), 6, 0, "62", NULL },
    { "Vista", COMPAT(VISTA), 6, 0, "62", NULL },
    { "Windows 7", COMPAT(WIN7), 6, 0, "62", NULL },
    { "Windows 8", COMPAT(WIN8), 6, 0, "62", NULL },
    { "Windows 8.1", COMPAT(WIN81), 6, 0, "63", NULL },
    { "Vista to 8.1", COMPAT(VISTA WIN7 WIN8 WIN81), 6, 0, "63", NULL },
    { "Windows 10", COMPAT(WIN10), 6, 0, "10", NULL },
    { "Windows 7 and 10", COMPAT(WIN7 WIN10), 6, 0, "10", NULL },
    { "OS version 6.3 in the header", NULL, 6, 3, "63", NULL },
    { "OS version 10.0 in the header", NULL, 10, 0, "10", NULL },
    { "OS version 4.0 in the header", NULL, 4, 0, "62", NULL },
    /* the program decides, whatever context is active */
    { "no manifest, a context for Windows 10 active", NULL, 6, 0, "62", COMPAT(WIN10) },
    { "Windows 10, a context for Windows 7 active", COMPAT(WIN10), 6, 0, "10", COMPAT(WIN7) },
};
static char dir[MAX_PATH - 32];
static void write_manifest(const char *path, const char *inner)
{
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (!f) return;
    fprintf(f, "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
               "<assemblyIdentity type=\"win32\" name=\"Told\" version=\"1.0.0.0\"/>%s</assembly>", inner);
    fclose(f);
}
static void run_case(int i, const char *self)
{
    char exe[MAX_PATH], manifest[MAX_PATH], context[MAX_PATH], cmd[4 * MAX_PATH];
    snprintf(exe, sizeof exe, "%s\\t%d.exe", dir, i);
    snprintf(manifest, sizeof manifest, "%s\\t%d.exe.manifest", dir, i);
    snprintf(context, sizeof context, "%s\\c%d.manifest", dir, i);
    CHECK(CopyFileA(self, exe, FALSE));
    FILE *f = fopen(exe, "r+b");
    LONG nt = 0;
    CHECK(f && !fseek(f, 0x3C, SEEK_SET) && fread(&nt, 4, 1, f) == 1 &&
          !fseek(f, nt + (LONG)offsetof(IMAGE_NT_HEADERS, OptionalHeader.MajorOperatingSystemVersion), SEEK_SET) &&
          fwrite(&cases[i].os_major, 2, 1, f) == 1 && fwrite(&cases[i].os_minor, 2, 1, f) == 1);
    if (f) fclose(f);
    if (cases[i].manifest) write_manifest(manifest, cases[i].manifest);
    if (cases[i].context) write_manifest(context, cases[i].context);
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\" \"%s\"", exe, cases[i].want, dir, cases[i].context ? context : "");
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (code) { printf("FAIL %s: exit code %lu\n", cases[i].name, code); fails++; }
    fflush(stdout);
    DeleteFileA(exe); DeleteFileA(manifest); DeleteFileA(context);
}
static void all_cases(void)
{
    char self[MAX_PATH], tmp[MAX_PATH - 64], path[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%stold%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    snprintf(path, sizeof path, "%s\\kernel32.dll", dir);
    CHECK(CopyFileA("C:\\Windows\\System32\\kernel32.dll", path, FALSE));
    snprintf(path, sizeof path, "%s\\explorer.exe", dir);
    CHECK(CopyFileA("C:\\Windows\\explorer.exe", path, FALSE));
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) run_case((int)i, self);
    DeleteFileA(path);
    snprintf(path, sizeof path, "%s\\kernel32.dll", dir);
    DeleteFileA(path);
    CHECK(RemoveDirectoryA(dir));
}
int main(int argc, char **argv)
{
    const char *want = argc > 1 ? argv[1] : "62";
    if (!strcmp(want, "cases")) all_cases();
    else {
        if (argc > 3 && *argv[3]) {   /* a case with an active context */
            ACTCTXA c = { .cbSize = sizeof c, .lpSource = argv[3] };
            ULONG_PTR cookie;
            HANDLE h = CreateActCtxA(&c);
            CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &cookie));
        }
        if (!strcmp(want, "10")) told(10, 0, 26100);
        else if (!strcmp(want, "63")) told(6, 3, 9600);
        else told(6, 2, 9200);
        if (argc > 2) {   /* copies of Windows' files in another folder */
            WCHAR w[MAX_PATH];
            swprintf(w, MAX_PATH, L"%hs\\kernel32.dll", argv[2]);
            file_version(w, MAKELONG(0, 10));
            swprintf(w, MAX_PATH, L"%hs\\explorer.exe", argv[2]);
            file_version(w, MAKELONG(0, 10));
            return fails != 0;
        }
    }
    printf(fails ? "TOLD VERSION FAILED\n" : "TOLD VERSION OK\n");
    return fails != 0;
}
