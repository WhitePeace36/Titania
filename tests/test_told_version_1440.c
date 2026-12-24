/* The Windows version a program is told, as recorded on Windows 11 26100, x64 = x86 (win-26100-q1440, run21 p37_sweep326, rows q1440.m.*, .h.*, .d.*;
 * own-tests presentation.c:323, :326, wave_1372:157, :158, wave_906.c:374, wave_1374b:280; RUN18 CE b6): GetVersion, GetVersionEx, VerifyVersionInfo and
 * the C runtime tell 6.2.9200, 6.3.9600 or 10.0.26100, GetFileVersionInfo the same major.minor for the files of Windows by full path;
 * everything else says 10.0.26100. Without an argument: this program has no manifest; "10": test_told_version10_1440.exe, whose
 * manifest names Windows 10; "cases": copies of the program with other manifests and PE headers; "forms": with a manifest that names Windows 10
 * in unusual forms. Which files count as files of Windows and the forms: sweep339_oracle.c, run21 p40_sweep339, rows q1440.files.* and
 * q1440.manifest.*. */
#include <windows.h>
#include <shlwapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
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

/* a file with another version than Windows' 10.0, the same for every program */
static void own_version(const WCHAR *file, DWORD version, DWORD product, const WCHAR *text)
{
    static BYTE data[8192];
    VS_FIXEDFILEINFO *f = NULL;
    WCHAR *s = NULL;
    UINT n = 0;
    CHECK(GetFileVersionInfoW(file, 0, sizeof data, data) && VerQueryValueW(data, L"\\", (void **)&f, &n));
    CHECK(f && f->dwFileVersionMS == version && f->dwProductVersionMS == product && HIWORD(f->dwFileVersionLS) == 26100);
    if (f && f->dwFileVersionMS != version) printf("  %ls: %u.%u\n", file, HIWORD(f->dwFileVersionMS), LOWORD(f->dwFileVersionMS));
    CHECK(!text || (VerQueryValueW(data, L"\\StringFileInfo\\040904B0\\FileVersion", (void **)&s, &n) && s && !wcsncmp(s, text, wcslen(text))));
}
/* version 6 of the common controls, below WinSxS (q1440.files.WinSxS.comctl32), and the resource of the loaded module */
static void comctl32_6(void)
{
    char tmp[MAX_PATH - 32], path[MAX_PATH];
    WCHAR file[MAX_PATH] = L"";
    GetTempPathA(sizeof tmp, tmp);
    snprintf(path, sizeof path, "%stold6_%lu.manifest", tmp, GetCurrentProcessId());
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (!f) return;
    fputs("<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
          "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
          "</dependentAssembly></dependency></assembly>", f);
    fclose(f);
    ACTCTXA c = { .cbSize = sizeof c, .lpSource = path };
    ULONG_PTR cookie = 0;
    HANDLE h = CreateActCtxA(&c);
    CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &cookie));
    HMODULE m = LoadLibraryA("comctl32.dll");
    CHECK(DeactivateActCtx(0, cookie));
    ReleaseActCtx(h);
    DeleteFileA(path);
    CHECK(m && GetModuleFileNameW(m, file, MAX_PATH) && StrStrIW(file, L"\\WinSxS\\"));
    own_version(file, MAKELONG(10, 6), MAKELONG(0, 10), L"6.10 (WinBuild");
    HRSRC r = FindResourceA(m, MAKEINTRESOURCEA(VS_VERSION_INFO), (char *)RT_VERSION);
    VS_FIXEDFILEINFO *info = NULL;
    UINT n = 0;
    CHECK(r && VerQueryValueW(LockResource(LoadResource(m, r)), L"\\", (void **)&info, &n) && info->dwFileVersionMS == MAKELONG(10, 6));
    FreeLibrary(m);
}

/* ==== the files (sweep339_oracle.c: q1440.files.*) ==== */
static void files(void)
{
    static const WCHAR *const windows[] = {
        L"kernel32.dll", L"C:\\WINDOWS\\SYSTEM32\\KERNEL32.DLL", L"C:/Windows/System32/kernel32.dll", L"C:\\Windows\\.\\System32\\..\\System32\\kernel32.dll",
        L"\\\\?\\C:\\Windows\\System32\\kernel32.dll", L"\\\\.\\C:\\Windows\\System32\\kernel32.dll", L"\\Windows\\System32\\kernel32.dll", L"C:kernel32.dll",
        L".\\kernel32.dll", L"..\\System32\\kernel32.dll", L"C:\\Windows\\System32\\version.dll", L"C:\\Windows\\regedit.exe", L"C:\\Windows\\System32\\mscoree.dll",
        L"C:\\Windows\\System32\\ucrtbase.dll", L"C:\\Windows\\System32\\cmd.exe",
        L"C:\\Windows\\System32\\oleaut32.dll", L"C:\\Windows\\System32\\wbem\\wmiutils.dll",
        L"C:\\Windows\\System32\\vbscript.dll", L"C:\\Windows\\System32\\scrrun.dll",   /* run22 p42_versions.tsv, usual files */
    };
    static const struct { const WCHAR *file; WORD build, revision; } made[] = {   /* put into System32, under names Windows does not have */
        { L"C:\\Windows\\System32\\told_copy.dll", 0, 0 }, { L"C:\\Windows\\System32\\told_40219.dll", 40219, 325 },
        { L"C:\\Windows\\System32\\told_26100.dll", 26100, 1 }, { L"C:\\Windows\\System32\\told_19041.dll", 19041, 1 },
    };
    static const struct { const WCHAR *file; DWORD version, product; const WCHAR *text; } own[] = {   /* another version than Windows', whoever asks */
        { L"C:\\Windows\\System32\\msvcrt.dll", MAKELONG(0, 7), MAKELONG(0, 10), L"7.0.26100." },
        { L"C:\\Windows\\System32\\comctl32.dll", MAKELONG(82, 5), MAKELONG(0, 10), L"5.82 (WinBuild" },
        { L"C:\\Windows\\System32\\msxml3.dll", MAKELONG(110, 8), MAKELONG(110, 8), NULL },
        { L"C:\\Windows\\System32\\mshtml.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Windows\\System32\\ieframe.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Program Files\\Internet Explorer\\iexplore.exe", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        /* run22 p42_versions.tsv */
        { L"C:\\Windows\\System32\\wininet.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Windows\\System32\\urlmon.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Windows\\System32\\iertutil.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Windows\\System32\\jscript9.dll", MAKELONG(0, 11), MAKELONG(0, 11), L"11.00.26100." },
        { L"C:\\Windows\\System32\\wmp.dll", MAKELONG(0, 12), MAKELONG(0, 12), L"12.0.26100." },
        { L"C:\\Windows\\System32\\wmvcore.dll", MAKELONG(0, 12), MAKELONG(0, 12), L"12.0.26100." },
        { L"C:\\Windows\\System32\\wmasf.dll", MAKELONG(0, 12), MAKELONG(0, 12), L"12.0.26100." },
        { L"C:\\Windows\\System32\\msi.dll", MAKELONG(0, 5), MAKELONG(0, 5), L"5.0.26100." },
        { L"C:\\Windows\\System32\\msxml6.dll", MAKELONG(30, 6), MAKELONG(30, 6), L"6.30.26100." },
    };
    /* the same version told to every program: DirectPlay's 10.0 (recorded); Titania's 10.0 for a file with another one on Windows, or not recorded */
    static const WCHAR *const same[] = {
        L"C:\\Windows\\System32\\dpnet.dll", L"C:\\Windows\\System32\\dpnhupnp.dll", L"C:\\Windows\\System32\\atl.dll",
        L"C:\\Windows\\System32\\vulkan-1.dll", L"C:\\Windows\\System32\\opencl.dll", L"C:\\Windows\\System32\\msiexec.exe",
#ifdef _WIN64
        L"C:\\Windows\\System32\\SearchIndexer.exe",   /* (32-bit Titania has none) */
#endif
    };
    for (unsigned i = 0; i < sizeof same / sizeof *same; i++) file_version(same[i], MAKELONG(0, 10));
    file_version(L"C:\\Windows\\System32\\jscript.dll", MAKELONG(2, 6));
    for (unsigned i = 0; i < sizeof own / sizeof *own; i++) own_version(own[i].file, own[i].version, own[i].product, own[i].text);
    comctl32_6();
    WCHAR before[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, before);
    CHECK(SetCurrentDirectoryW(L"C:\\Windows\\System32"));   /* so a bare name is a full path to it */
    for (unsigned i = 0; i < sizeof windows / sizeof *windows; i++) file_version(windows[i], MAKELONG(2, 6));
    file_version(L"KERNEL32", MAKELONG(0, 10));
    file_version(L"C:\\Windows\\System32\\kernel32", MAKELONG(0, 10));
    CHECK(SetCurrentDirectoryW(before));
    for (unsigned i = 0; i < sizeof made / sizeof *made; i++) {
        static BYTE data[8192];
        VS_FIXEDFILEINFO *f = NULL;
        UINT n = 0;
        DWORD got = 0;
        CHECK(CopyFileW(L"C:\\Windows\\System32\\kernel32.dll", made[i].file, FALSE));
        if (made[i].build) {
            HANDLE h = CreateFileW(made[i].file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            const DWORD size = GetFileSize(h, NULL);
            BYTE *b = malloc(size);
            CHECK(b && ReadFile(h, b, size, &got, NULL) && got == size);
            for (DWORD at = 0; at + sizeof *f <= got && !f; at += 4)
                if (*(DWORD *)(b + at) == VS_FFI_SIGNATURE && *(DWORD *)(b + at + 4) == VS_FFI_STRUCVERSION) f = (void *)(b + at);
            CHECK(f != NULL);
            if (f) f->dwFileVersionLS = MAKELONG(made[i].revision, made[i].build);
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            CHECK(WriteFile(h, b, size, &got, NULL) && got == size);
            CloseHandle(h);
            free(b);
            f = NULL;
        }
        CHECK(GetFileVersionInfoW(made[i].file, 0, sizeof data, data) && VerQueryValueW(data, L"\\", (void **)&f, &n));
        CHECK(f && f->dwFileVersionMS == MAKELONG(0, 10) && (!made[i].build || f->dwFileVersionLS == (DWORD)MAKELONG(made[i].revision, made[i].build)));
        CHECK(DeleteFileW(made[i].file));
    }
}
/* GetFileVersionInfoByHandle allocates the block and tells every program the real version (run22 p41_sweep341, q1440.byhandle.*) */
static void by_handle(void)
{
    const WCHAR *const kernel = L"C:\\Windows\\System32\\kernel32.dll";
    VS_FIXEDFILEINFO *f = NULL;
    UINT n = 0;
    void *data = NULL;
    DWORD len = 0;
    BOOL (WINAPI *info)(DWORD, HANDLE, void **, DWORD *) = (void *)GetProcAddress(LoadLibraryA("version.dll"), "GetFileVersionInfoByHandle");
    HANDLE h = CreateFileW(kernel, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    for (DWORD flags = 0; flags <= 2; flags += 2) {
        CHECK(info && info(flags, h, &data, &len) && data && len == GetFileVersionInfoSizeW(kernel, NULL));
        CHECK(data && VerQueryValueW(data, L"\\", (void **)&f, &n) && f->dwFileVersionMS == MAKELONG(0, 10) && f->dwProductVersionMS == MAKELONG(0, 10));
        LocalFree(data);
        data = NULL;
    }
    CloseHandle(h);
    h = CreateFileW(kernel, 0, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    SetLastError(0);
    CHECK(!info(0, h, &data, &len) && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND && !data && !len);
    CloseHandle(h);
    SetLastError(0);
    CHECK(!info(0, (HANDLE)(ULONG_PTR)0xdead0, &data, &len) && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND && !data && !len);
}

#define OS(id) "<supportedOS Id=\"{" id "}\"/>"
#define COMPAT(inner) "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>" inner "</application></compatibility>"
#define VISTA OS("e2011457-1546-43c5-a5fe-008deee3d3f0")
#define WIN7 OS("35138b9a-5d96-4fbd-8e2d-a2440225f93a")
#define WIN8 OS("4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38")
#define WIN81 OS("1f676c76-80e1-4239-95bb-83d0f6d0da78")
#define WIN10 OS("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a")
#define TRUST "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>"
static const struct { const char *name, *manifest; WORD os_major, os_minor; const char *want, *context; WORD sub_major, sub_minor; /* 0: as built */ } cases[] = {
    { "no manifest", NULL, 6, 0, "62", NULL, 0, 0 },
    { "assembly only", "", 6, 0, "62", NULL, 0, 0 },
    { "trustInfo only", TRUST, 6, 0, "62", NULL, 0, 0 },
    { "empty compatibility", COMPAT(""), 6, 0, "62", NULL, 0, 0 },
    { "unknown GUID", COMPAT(OS("11111111-2222-3333-4444-555555555555")), 6, 0, "62", NULL, 0, 0 },
    { "Vista", COMPAT(VISTA), 6, 0, "62", NULL, 0, 0 },
    { "Windows 7", COMPAT(WIN7), 6, 0, "62", NULL, 0, 0 },
    { "Windows 8", COMPAT(WIN8), 6, 0, "62", NULL, 0, 0 },
    { "Windows 8.1", COMPAT(WIN81), 6, 0, "63", NULL, 0, 0 },
    { "Vista to 8.1", COMPAT(VISTA WIN7 WIN8 WIN81), 6, 0, "63", NULL, 0, 0 },
    { "Windows 10", COMPAT(WIN10), 6, 0, "10", NULL, 0, 0 },
    { "Windows 7 and 10", COMPAT(WIN7 WIN10), 6, 0, "10", NULL, 0, 0 },
    { "OS version 6.3 in the header", NULL, 6, 3, "63", NULL, 0, 0 },
    { "a manifest without compatibility, OS version 6.3 in the header", TRUST, 6, 3, "63", NULL, 0, 0 },
    { "OS version 10.0 in the header", NULL, 10, 0, "10", NULL, 0, 0 },
    { "OS version 4.0 in the header", NULL, 4, 0, "62", NULL, 0, 0 },
    /* the subsystem version (sweep329: q1440.subsys.as_built.*; Windows starts 6.3 and higher only with a load configuration) */
    { "OS version 6.0, subsystem 6.1", NULL, 6, 0, "62", NULL, 6, 1 },
    { "OS version 6.0, subsystem 6.3", NULL, 6, 0, "63", NULL, 6, 3 },
    { "OS version 6.0, subsystem 6.10", NULL, 6, 0, "63", NULL, 6, 10 },
    { "OS version 6.0, subsystem 10.0", NULL, 6, 0, "10", NULL, 10, 0 },
    { "OS version 6.3, subsystem 6.0", NULL, 6, 3, "63", NULL, 6, 0 },
    { "OS version 10.0, subsystem 6.0", NULL, 10, 0, "10", NULL, 6, 0 },
    { "Windows 8.1, OS version 6.0, subsystem 10.0", COMPAT(WIN81), 6, 0, "10", NULL, 10, 0 },
    { "Windows 8.1, OS version 10.0, subsystem 10.0", COMPAT(WIN81), 10, 0, "10", NULL, 10, 0 },
    /* the program decides, whatever context is active */
    { "no manifest, a context for Windows 10 active", NULL, 6, 0, "62", COMPAT(WIN10), 0, 0 },
    { "Windows 10, a context for Windows 7 active", COMPAT(WIN10), 6, 0, "10", COMPAT(WIN7), 0, 0 },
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
static void start(const char *name, char *cmd)
{
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (code) { printf("FAIL %s: exit code %lu\n", name, code); fails++; }
    fflush(stdout);
}
/* a program for Windows 8.1 or newer has a load configuration, or it does not start (q1440.subsys.no_load_configuration, sweep329) */
static const IMAGE_LOAD_CONFIG_DIRECTORY load_config = { .Size = sizeof load_config };
static void run_case(int i, const char *self)
{
    const IMAGE_DATA_DIRECTORY config = { (DWORD)((const BYTE *)&load_config - (const BYTE *)GetModuleHandleA(NULL)), sizeof load_config };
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
    CHECK(!cases[i].sub_major || (!fseek(f, nt + (LONG)offsetof(IMAGE_NT_HEADERS, OptionalHeader.MajorSubsystemVersion), SEEK_SET) &&
                                  fwrite(&cases[i].sub_major, 2, 1, f) == 1 && fwrite(&cases[i].sub_minor, 2, 1, f) == 1 &&
                                  !fseek(f, nt + (LONG)offsetof(IMAGE_NT_HEADERS, OptionalHeader.DataDirectory[10]), SEEK_SET) && fwrite(&config, sizeof config, 1, f) == 1));
    if (f) fclose(f);
    if (cases[i].manifest) write_manifest(manifest, cases[i].manifest);
    if (cases[i].context) write_manifest(context, cases[i].context);
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\" \"%s\"", exe, cases[i].want, dir, cases[i].context ? context : "");
    start(cases[i].name, cmd);
    DeleteFileA(exe); DeleteFileA(manifest); DeleteFileA(context);
}
/* ==== the forms of a manifest (sweep339_oracle.c: q1440.manifest.*), as resource 1 of the program unless it says otherwise ==== */
#define XD "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
#define XD16 "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"yes\"?>"
#define A1 "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
#define A2 "</assembly>"
#define C1 "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>"
#define C2 "</application></compatibility>"
#define ID10 "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"
#define UNKNOWN OS("14401440-1440-1440-1440-144014401440")
enum { AS_IS, UTF16, UTF16_MARK, UTF16_ZEROS /* a mark, zeros behind the end */, UTF8_MARK, BESIDE, CAPITALS /* beside it: F0.EXE.MANIFEST */, WIN81_INSIDE /* and this one beside it */,
       RESOURCE_2, NEUTRAL, EMPTY };
static const struct { const char *name, *text; int how; const char *want; } forms[] = {
    { "id in capitals", XD A1 C1 OS("8E0F7A12-BFB3-4FE8-B9A5-48FD50A15A9A") C2 A2, AS_IS, "10" },
    { "no XML declaration", A1 COMPAT(WIN10) A2, AS_IS, "10" },
    { "blank lines before the declaration", "\r\n\r\n" XD A1 COMPAT(WIN10) A2, AS_IS, "10" },
    { "blank lines and no declaration", "\r\n\r\n" A1 COMPAT(WIN10) A2, AS_IS, "10" },
    { "a prefix for every element", XD "<asmv1:assembly xmlns:asmv1=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><c:compatibility xmlns:c=\"urn:schemas-microsoft-com:compatibility.v1\">"
      "<c:application><c:supportedOS Id=\"" ID10 "\"/></c:application></c:compatibility></asmv1:assembly>", AS_IS, "10" },
    { "compatibility without its namespace", XD A1 "<compatibility><application>" WIN10 C2 A2, AS_IS, "62" },
    { "compatibility by prefix, application in asm.v1", XD "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" xmlns:c=\"urn:schemas-microsoft-com:compatibility.v1\" manifestVersion=\"1.0\">"
      "<c:compatibility><application>" WIN10 "</application></c:compatibility>" A2, AS_IS, "62" },
    { "supportedOS without application", XD A1 "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" WIN10 "</compatibility>" A2, AS_IS, "62" },
    { "two compatibility elements", XD A1 COMPAT(WIN81) COMPAT(WIN10) A2, AS_IS, "10" },
    { "two application elements", XD A1 C1 WIN81 "</application><application>" WIN10 C2 A2, AS_IS, "10" },
    { "8.1 after 10", XD A1 COMPAT(WIN10 WIN81) A2, AS_IS, "10" },
    { "10 twice", XD A1 COMPAT(WIN10 WIN10) A2, AS_IS, "10" },
    { "an unknown id and 10", XD A1 COMPAT(UNKNOWN WIN10) A2, AS_IS, "10" },
    { "an unknown id only", XD A1 COMPAT(UNKNOWN) A2, AS_IS, "62" },
    { "in a comment", XD A1 COMPAT("<!-- " WIN10 " -->") A2, AS_IS, "62" },
    { "comments beside it", XD "<!-- x -->" A1 "<!-- y -->" COMPAT("<!-- z -->" WIN10) A2, AS_IS, "10" },
    { "single quotes", "<?xml version='1.0' encoding='UTF-8'?><assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'><compatibility xmlns='urn:schemas-microsoft-com:compatibility.v1'>"
      "<application><supportedOS Id='" ID10 "'/></application></compatibility></assembly>", AS_IS, "10" },
    { "supportedOS with an end tag", XD A1 COMPAT("<supportedOS Id=\"" ID10 "\"></supportedOS>") A2, AS_IS, "10" },
    { "supportedOS with text", XD A1 COMPAT("<supportedOS Id=\"" ID10 "\">x</supportedOS>") A2, AS_IS, "10" },
    { "UTF-16 with a mark", XD16 A1 COMPAT(WIN10) A2, UTF16_MARK, "10" },
    { "UTF-8 with a mark", XD A1 COMPAT(WIN10) A2, UTF8_MARK, "10" },
    { "beside the program", XD A1 COMPAT(WIN10) A2, BESIDE, "10" },
    { "8.1 inside, 10 beside the program", XD A1 COMPAT(WIN10) A2, WIN81_INSIDE, "63" },
    { "resource 2", XD A1 COMPAT(WIN10) A2, RESOURCE_2, "62" },
    { "language neutral", XD A1 COMPAT(WIN10) A2, NEUTRAL, "10" },
    { "maxversiontested", XD A1 COMPAT("<maxversiontested Id=\"10.0.18362.0\"/>" WIN10) A2, AS_IS, "10" },
    { "an unknown element inside", XD A1 COMPAT("<foo bar=\"1\"/>" WIN10) A2, AS_IS, "10" },
    { "an empty resource", "", EMPTY, "62" },
    /* not recorded: a file system without case */
    { "beside the program, in capitals", XD A1 COMPAT(WIN10) A2, CAPITALS, "10" },
    /* Windows does not start these (error 14001), Titania does and tells the real version */
    { "a byte that is no UTF-8", XD A1 "<description>caf\xE9 </description>" COMPAT(WIN10) A2, AS_IS, "10" },
    { "two hyphens in a comment", XD A1 "<!-- a -- b -->" COMPAT(WIN10) A2, AS_IS, "10" },
    { "a bare &", XD A1 "<description>a & b</description>" COMPAT(WIN10) A2, AS_IS, "10" },
    { "a missing end tag", XD A1 COMPAT(WIN10), AS_IS, "10" },
    { "UTF-16 without a mark", XD16 A1 COMPAT(WIN10) A2, UTF16, "10" },
    { "UTF-16, zeros behind the end", XD16 A1 COMPAT(WIN10) A2, UTF16_ZEROS, "10" },
};
static void run_form(int i, const char *self)
{
    static BYTE text[4096];
    static const char win81[] = XD A1 COMPAT(WIN81) A2;
    const int how = forms[i].how;
    char exe[MAX_PATH], beside[MAX_PATH] = "", cmd[4 * MAX_PATH];
    int n = (int)strlen(forms[i].text);
    if (how == UTF16 || how == UTF16_MARK || how == UTF16_ZEROS) {
        WCHAR *w = (WCHAR *)text;
        if (how != UTF16) *w++ = 0xFEFF;
        for (int k = 0; k < n; k++) *w++ = (BYTE)forms[i].text[k];
        if (how == UTF16_ZEROS) { *w++ = 0; *w++ = 0; }
        n = (int)((BYTE *)w - text);
    } else if (how == UTF8_MARK) {
        memcpy(text, "\xEF\xBB\xBF", 3);
        memcpy(text + 3, forms[i].text, n);
        n += 3;
    } else memcpy(text, forms[i].text, n + 1);
    if (how == EMPTY) n = 1;   /* one zero */
    snprintf(exe, sizeof exe, "%s\\f%d.exe", dir, i);
    CHECK(CopyFileA(self, exe, FALSE));
    if (how == BESIDE || how == CAPITALS || how == WIN81_INSIDE) {
        snprintf(beside, sizeof beside, how == CAPITALS ? "%s\\F%d.EXE.MANIFEST" : "%s\\f%d.exe.manifest", dir, i);
        FILE *f = fopen(beside, "wb");
        CHECK(f && fwrite(text, 1, n, f) == (size_t)n);
        if (f) fclose(f);
    }
    if (how != BESIDE && how != CAPITALS) {
        HANDLE u = BeginUpdateResourceA(exe, TRUE);
        CHECK(UpdateResourceA(u, (char *)24 /* RT_MANIFEST */, (char *)(INT_PTR)(how == RESOURCE_2 ? 2 : 1), how == NEUTRAL ? 0 : 0x409,
                              how == WIN81_INSIDE ? (void *)win81 : text, how == WIN81_INSIDE ? sizeof win81 - 1 : (DWORD)n));
        CHECK(EndUpdateResourceA(u, FALSE));
    }
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\"", exe, forms[i].want, dir);
    start(forms[i].name, cmd);
    DeleteFileA(exe);
    if (*beside) DeleteFileA(beside);
}
static void all_cases(BOOL of_forms)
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
    if (of_forms) for (unsigned i = 0; i < sizeof forms / sizeof *forms; i++) run_form((int)i, self);
    else for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) run_case((int)i, self);
    DeleteFileA(path);
    snprintf(path, sizeof path, "%s\\kernel32.dll", dir);
    DeleteFileA(path);
    CHECK(RemoveDirectoryA(dir));
}
int main(int argc, char **argv)
{
    const char *want = argc > 1 ? argv[1] : "62";
    if (!strcmp(want, "cases") || !strcmp(want, "forms")) all_cases(*want == 'f');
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
        if (argc == 1) { files(); by_handle(); }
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
