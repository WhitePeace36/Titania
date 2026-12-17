/*
 * wave_1045_ninja_libarchive: what ninja's and libarchive's upstream test suites (MSVC builds) found.
 *   1. attrib.exe (builtin): +R/-R/+H/-H/+S/-S/+A/-A, display mode, wildcards (files only; /D folders too), /S,
 *      "Not resetting hidden file", bad switches and names that match nothing (exit 1).
 *   2. cmd.exe "1>&2": the top-level std handles are inheritable, so a child given GetStdHandle(STD_ERROR_HANDLE)
 *      writes its stderr there, not into stdout (ninja MSVCHelperTest.NoReadOfStderr).
 *   3. cmd.exe "dir" without /b: the Windows listing (ninja SubprocessTest: "cmd /c dir \" exited 1).
 *      cmd, attrib, reg, netsh and schtasks are console (CUI) programs: a GUI one does not get the console stderr.
 *   4. FindFirstFile(Ex) on "cc:\*", "C:\a:b\*", "cc:foo", SetFileAttributes on "cc:\foo": ERROR_INVALID_NAME, as
 *      GetFileAttributes (ninja's stat cache).
 *   5. GetFullPathNameA: a result of MAX_PATH characters or more fails with ERROR_FILENAME_EXCED_RANGE; the W
 *      function has no such limit.
 *   6. FILE_SUPPORTS_SPARSE_FILES in GetVolumeInformation(ByHandle) and FileFsAttributeInformation;
 *      FSCTL_SET_SPARSE / FSCTL_SET_ZERO_DATA / FSCTL_QUERY_ALLOCATED_RANGES (libarchive's sparse tests).
 *   7. The host's TMPDIR stays out of the Windows environment (libarchive took "/tmp/..." for its work folder,
 *      which is no absolute Windows path). The runner sets TMPDIR.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

static char dir[MAX_PATH - 64];   /* the work folder (in %TEMP%) */

static void drain(HANDLE r, char *buf, DWORD cap)
{
    DWORD tot = 0, n;
    while (tot + 1 < cap && ReadFile(r, buf + tot, cap - 1 - tot, &n, NULL) && n) tot += n;
    buf[tot] = 0;
}
/* runs cmd; its stdout (and stderr, when err_out) in pipes, else stderr is err_h; the exit code, or -1 */
static int run(const char *cmd, char *out, DWORD out_cap, char *err_out, DWORD err_cap, HANDLE err_h)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL);
    HANDLE r, w, er = NULL, ew = NULL;
    if (!CreatePipe(&r, &w, &sa, 0)) return -1;
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    if (err_out) { CreatePipe(&er, &ew, &sa, 0); SetHandleInformation(er, HANDLE_FLAG_INHERIT, 0); }
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul; si.hStdOutput = w; si.hStdError = err_out ? ew : err_h;
    char line[1024];
    snprintf(line, sizeof line, "%s", cmd);
    BOOL ok = CreateProcessA(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(w); if (ew) CloseHandle(ew); CloseHandle(nul);
    if (!ok) { CloseHandle(r); if (er) CloseHandle(er); return -1; }
    drain(r, out, out_cap);
    if (er) drain(er, err_out, err_cap);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(r); if (er) CloseHandle(er);
    return (int)ec;
}
static void path(char *p, const char *name) { snprintf(p, MAX_PATH, "%s\\%s", dir, name); }
static void touch(const char *name, DWORD size)
{
    char p[MAX_PATH]; path(p, name);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    static char buf[4096];
    DWORD n;
    if (size) CHECK(WriteFile(h, buf, size, &n, NULL) && n == size);
    CloseHandle(h);
}
static DWORD attrs(const char *name) { char p[MAX_PATH]; path(p, name); return GetFileAttributesA(p); }

/* ------------------------------------------------------------------ 1. attrib.exe */
static void test_attrib(void)
{
    char out[8192], cmd[1024];
    touch("a.txt", 0); touch("b.txt", 0);
    char sub[MAX_PATH]; path(sub, "sub"); CHECK(CreateDirectoryA(sub, NULL));
    touch("sub\\c.txt", 0);
    /* ninja's DiskInterfaceTest.RemoveFile: system("attrib +R file") through cmd and PATH */
    snprintf(cmd, sizeof cmd, "cmd /c attrib +R \"%s\\a.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0);
    CHECK((attrs("a.txt") & FILE_ATTRIBUTE_READONLY) && !(attrs("b.txt") & FILE_ATTRIBUTE_READONLY));
    snprintf(cmd, sizeof cmd, "attrib -r \"%s\\a.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && !(attrs("a.txt") & FILE_ATTRIBUTE_READONLY));
    /* display: "<13 columns><full path>" */
    snprintf(cmd, sizeof cmd, "attrib +H +A \"%s\\b.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && (attrs("b.txt") & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE)) == (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE));
    snprintf(cmd, sizeof cmd, "attrib \"%s\\b.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0);
    char want[MAX_PATH + 32]; snprintf(want, sizeof want, "A   H        %s\\b.txt\r\n", dir);
    if (strcmp(out, want)) printf("  attrib display: <%s> want <%s>\n", out, want);
    CHECK(!strcmp(out, want));
    /* a hidden file keeps everything unless the command names H */
    snprintf(cmd, sizeof cmd, "attrib +R \"%s\\b.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && strstr(out, "Not resetting hidden file - ") && !(attrs("b.txt") & FILE_ATTRIBUTE_READONLY));
    snprintf(cmd, sizeof cmd, "attrib -H +S \"%s\\b.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && (attrs("b.txt") & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) == FILE_ATTRIBUTE_SYSTEM);
    snprintf(cmd, sizeof cmd, "attrib -S -A \"%s\\b.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && !(attrs("b.txt") & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE)));
    /* a wildcard matches files only; /S goes into subfolders; /D takes folders too */
    snprintf(cmd, sizeof cmd, "attrib +R \"%s\\*\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0);
    CHECK((attrs("a.txt") & 1) && (attrs("b.txt") & 1) && !(attrs("sub") & 1) && !(attrs("sub\\c.txt") & 1));
    snprintf(cmd, sizeof cmd, "attrib +R \"%s\\*.txt\" /S", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && (attrs("sub\\c.txt") & 1) && !(attrs("sub") & 1));
    snprintf(cmd, sizeof cmd, "attrib +H \"%s\\s*\" /S /D", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && (attrs("sub") & FILE_ATTRIBUTE_HIDDEN));
    snprintf(cmd, sizeof cmd, "attrib -H \"%s\\sub\"", dir);   /* a folder named outright */
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && !(attrs("sub") & FILE_ATTRIBUTE_HIDDEN));
    snprintf(cmd, sizeof cmd, "attrib -R \"%s\\*.txt\" /S", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 0 && !(attrs("a.txt") & 1) && !(attrs("sub\\c.txt") & 1));
    /* failures: exit 1 */
    snprintf(cmd, sizeof cmd, "attrib +Z \"%s\\a.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 1 && strstr(out, "Parameter format not correct"));
    snprintf(cmd, sizeof cmd, "attrib /Q \"%s\\a.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 1 && strstr(out, "Parameter format not correct"));
    snprintf(cmd, sizeof cmd, "attrib +R \"%s\\nosuch.txt\"", dir);
    CHECK(run(cmd, out, sizeof out, NULL, 0, NULL) == 1 && strstr(out, "File not found - "));
    CHECK(run("cmd /c attrib +R +x 2>NUL", out, sizeof out, NULL, 0, NULL) == 1);
}

/* ------------------------------------------------------------------ 2. cmd "1>&2" with an inherited stderr */
/* the optional header's Subsystem of a system32 program; 0: unreadable */
static WORD subsystem_of(const char *name)
{
    char p[MAX_PATH];
    BYTE b[0x400] = { 0 };
    DWORD n = 0, lf;
    WORD ss = 0;
    snprintf(p, sizeof p, "C:\\windows\\system32\\%s", name);
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, b, sizeof b, &n, NULL);
    CloseHandle(h);
    memcpy(&lf, b + 0x3C, 4);
    if (n == sizeof b && lf + 24 + 70 <= n) memcpy(&ss, b + lf + 24 + 68, 2);
    return ss;
}
static void test_redirect(void)
{
    char out[1024], err[1024];
    DWORD fl = 0;
    /* console programs are CUI (CreateProcess hands them the console std handles a GUI child does not get) */
    static const char *const cui[] = { "cmd.exe", "attrib.exe", "reg.exe", "netsh.exe", "schtasks.exe" };
    for (int i = 0; i < 5; i++) {
        WORD ss = subsystem_of(cui[i]);
        if (ss != IMAGE_SUBSYSTEM_WINDOWS_CUI) printf("  %s: subsystem %u\n", cui[i], ss);
        CHECK(ss == IMAGE_SUBSYSTEM_WINDOWS_CUI);
    }
    CHECK(subsystem_of("notepad.exe") == IMAGE_SUBSYSTEM_WINDOWS_GUI);
    CHECK(GetHandleInformation(GetStdHandle(STD_ERROR_HANDLE), &fl) && (fl & HANDLE_FLAG_INHERIT));
    CHECK(GetHandleInformation(GetStdHandle(STD_OUTPUT_HANDLE), &fl) && (fl & HANDLE_FLAG_INHERIT));
    /* ninja's CLWrapper: stdout a pipe, stderr the parent's own */
    CHECK(run("cmd /c \"echo to stdout&& echo to stderr 1>&2", out, sizeof out, NULL, 0, GetStdHandle(STD_ERROR_HANDLE)) == 0);
    if (strcmp(out, "to stdout\r\n")) printf("  1>&2 stdout: <%s>\n", out);
    CHECK(!strcmp(out, "to stdout\r\n"));
    CHECK(run("cmd /c \"echo to stdout&& echo to stderr 1>&2", out, sizeof out, err, sizeof err, NULL) == 0);
    CHECK(!strcmp(out, "to stdout\r\n") && !strcmp(err, "to stderr \r\n"));
    /* left to right: 1>&2 makes stdout the stderr pipe, 2>&1 then keeps it there */
    CHECK(run("cmd /c echo both 1>&2 2>&1", out, sizeof out, err, sizeof err, NULL) == 0 && !strncmp(err, "both", 4) && !out[0]);
}

/* ------------------------------------------------------------------ 3. cmd "dir" */
static void test_dir(void)
{
    static char out[65536];
    char cmd[1024], err[1024];
    touch("big.bin", 1234);
    CHECK(run("cmd /c dir \\", out, sizeof out, err, sizeof err, NULL) == 0);   /* ninja's kSimpleCommand */
    CHECK(strstr(out, " Volume in drive ") && strstr(out, " Directory of ") && strstr(out, " Dir(s) ") && strstr(out, " bytes free\r\n"));
    snprintf(cmd, sizeof cmd, "cmd /c dir \"%s\"", dir);
    CHECK(run(cmd, out, sizeof out, err, sizeof err, NULL) == 0);
    CHECK(strstr(out, "             1,234 big.bin\r\n") && strstr(out, "    <DIR>          sub\r\n") && strstr(out, "    <DIR>          .\r\n"));
    CHECK(strstr(out, " File(s)") && strstr(out, " bytes\r\n"));
    snprintf(cmd, sizeof cmd, "cmd /c dir /b \"%s\\big*\"", dir);
    CHECK(run(cmd, out, sizeof out, err, sizeof err, NULL) == 0 && !strcmp(out, "big.bin\r\n"));
    snprintf(cmd, sizeof cmd, "cmd /c dir \"%s\\nosuch*\"", dir);
    CHECK(run(cmd, out, sizeof out, err, sizeof err, NULL) == 1 && strstr(err, "File Not Found"));
}

/* ------------------------------------------------------------------ 4. FindFirstFile on a bad folder name */
static void test_find_bad_name(void)
{
    WIN32_FIND_DATAA fd;
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileExA("cc:\\*", FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("cc:\\foo", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("a*b\\*", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    WIN32_FILE_ATTRIBUTE_DATA ad;
    SetLastError(0xdeadbeef);
    CHECK(!GetFileAttributesExA("cc:\\foo", GetFileExInfoStandard, &ad) && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(!SetFileAttributesA("cc:\\foo", FILE_ATTRIBUTE_NORMAL) && GetLastError() == ERROR_INVALID_NAME);
    /* a ':' in a folder of the path, or anywhere in a relative pattern; '|' */
    char bad[MAX_PATH];
    snprintf(bad, sizeof bad, "%s\\a:b\\*", dir);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA(bad, &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("cc:foo", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("a|b", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
    /* the same for the other path calls (siblings) */
    SetLastError(0xdeadbeef);
    CHECK(!SetCurrentDirectoryA("cc:\\foo") && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(!RemoveDirectoryA("cc:\\foo") && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdeadbeef);
    CHECK(!MoveFileA("cc:\\foo", "w1045-x") && GetLastError() == ERROR_INVALID_NAME);
    char src[MAX_PATH]; path(src, "mv.txt");
    touch("mv.txt", 0);
    SetLastError(0xdeadbeef);
    CHECK(!MoveFileA(src, "cc:\\x") && GetLastError() == ERROR_INVALID_NAME);   /* the source is there: the new name is bad */
    SetLastError(0xdeadbeef);
    CHECK(!MoveFileA("nosuchfile1045", "cc:\\x") && GetLastError() == ERROR_FILE_NOT_FOUND);   /* the source opens first */
    CHECK(DeleteFileA(src));
    /* unchanged: a missing folder, a missing file */
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("nosuchdir1045\\*", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(FindFirstFileA("nosuchfile1045*", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* ------------------------------------------------------------------ 5. GetFullPathNameA past MAX_PATH */
static void test_full_path(void)
{
    char cwd[MAX_PATH + 1], rel[MAX_PATH + 1], buf[MAX_PATH * 2];
    DWORD cl = GetCurrentDirectoryA(sizeof cwd, cwd);
    CHECK(cl && cl < MAX_PATH - 10);
    /* ninja's ShortRelativeButTooLongAbsolutePath: a relative path of exactly MAX_PATH characters */
    for (int i = 0; i < MAX_PATH; i++) rel[i] = (i < MAX_PATH - 1 && i % 10 == 4) ? '\\' : 'a';
    rel[MAX_PATH] = 0;
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameA(rel, MAX_PATH, buf, NULL) == 0 && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameA(rel, sizeof buf, buf, NULL) == 0 && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
    WCHAR wrel[MAX_PATH + 1], wbuf[MAX_PATH * 2];
    MultiByteToWideChar(CP_ACP, 0, rel, -1, wrel, MAX_PATH + 1);
    CHECK(GetFullPathNameW(wrel, MAX_PATH * 2, wbuf, NULL) > MAX_PATH);   /* the W function: no limit */
    /* the edge: a result of MAX_PATH - 1 characters fits, MAX_PATH does not */
    size_t base = strlen(cwd) + (cwd[strlen(cwd) - 1] == '\\' ? 0 : 1);
    size_t n = MAX_PATH - 1 - base;
    memset(rel, 'b', n); rel[n] = 0;
    CHECK(GetFullPathNameA(rel, sizeof buf, buf, NULL) == MAX_PATH - 1 && strlen(buf) == MAX_PATH - 1);
    rel[n] = 'b'; rel[n + 1] = 0;
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameA(rel, sizeof buf, buf, NULL) == 0 && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
    CHECK(GetFullPathNameA("a", sizeof buf, buf, NULL) == base + 1);
}

/* ------------------------------------------------------------------ 6. sparse files */
typedef LONG (WINAPI *qvif_t)(HANDLE, void *, void *, ULONG, int);
static void test_sparse(void)
{
    DWORD fl = 0, fl2 = 0, d;
    char vol[MAX_PATH + 1], fs[MAX_PATH + 1];
    CHECK(GetVolumeInformationA("C:\\", vol, sizeof vol, NULL, NULL, &fl, fs, sizeof fs) && (fl & FILE_SUPPORTS_SPARSE_FILES));
    char p[MAX_PATH]; path(p, "sparse.bin");
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(GetVolumeInformationByHandleW(h, NULL, 0, NULL, NULL, &fl2, NULL, 0) && fl2 == fl);
    qvif_t qvif = (qvif_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVolumeInformationFile");
    ULONG_PTR iosb[2]; BYTE fa[64];
    CHECK(qvif && qvif(h, iosb, fa, sizeof fa, 5 /* FileFsAttributeInformation */) == 0 && (*(ULONG *)fa & FILE_SUPPORTS_SPARSE_FILES));
    CHECK(!(GetFileAttributesA(p) & FILE_ATTRIBUTE_SPARSE_FILE));
    CHECK(DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &d, NULL));
    CHECK(GetFileAttributesA(p) & FILE_ATTRIBUTE_SPARSE_FILE);
    /* 4 MB: data at 0 and at 2 MB, the rest a hole */
    LARGE_INTEGER at; at.QuadPart = 4 << 20;
    CHECK(SetFilePointerEx(h, at, NULL, FILE_BEGIN) && SetEndOfFile(h));
    FILE_ZERO_DATA_INFORMATION z; z.FileOffset.QuadPart = 0; z.BeyondFinalZero.QuadPart = 4 << 20;
    CHECK(DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &d, NULL));
    at.QuadPart = 0; SetFilePointerEx(h, at, NULL, FILE_BEGIN); CHECK(WriteFile(h, "data", 4, &d, NULL));
    at.QuadPart = 2 << 20; SetFilePointerEx(h, at, NULL, FILE_BEGIN); CHECK(WriteFile(h, "data", 4, &d, NULL));
    FILE_ALLOCATED_RANGE_BUFFER q, r[8];
    q.FileOffset.QuadPart = 0; q.Length.QuadPart = 4 << 20;
    CHECK(DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof q, r, sizeof r, &d, NULL));
    CHECK(d == 2 * sizeof r[0] && r[0].FileOffset.QuadPart == 0 && r[1].FileOffset.QuadPart == 2 << 20 && r[0].Length.QuadPart < 2 << 20);
    /* failures: one range of room for two, a buffer under one range, BeyondFinalZero before FileOffset, no input */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof q, r, sizeof r[0], &d, NULL) && GetLastError() == ERROR_MORE_DATA && d == sizeof r[0]);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof q, r, 8, &d, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    z.FileOffset.QuadPart = 100; z.BeyondFinalZero.QuadPart = 10;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &d, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, NULL, 0, r, sizeof r, &d, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* FILE_SET_SPARSE_BUFFER { FALSE } clears it again */
    BOOLEAN off = FALSE;
    CHECK(DeviceIoControl(h, FSCTL_SET_SPARSE, &off, sizeof off, NULL, 0, &d, NULL) && !(GetFileAttributesA(p) & FILE_ATTRIBUTE_SPARSE_FILE));
    CloseHandle(h);
    CHECK(DeleteFileA(p));
}

/* ------------------------------------------------------------------ 7. no host TMPDIR */
static void test_tmpdir(void)
{
    char v[MAX_PATH];
    SetLastError(0xdeadbeef);
    CHECK(!GetEnvironmentVariableA("TMPDIR", v, sizeof v) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    CHECK(GetEnvironmentVariableA("TEMP", v, sizeof v) && v[1] == ':' && v[2] == '\\');
}

static void cleanup(void)
{
    static const char *const files[] = { "a.txt", "b.txt", "big.bin", "sub\\c.txt" };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        char p[MAX_PATH]; path(p, files[i]);
        SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
        DeleteFileA(p);
    }
    char p[MAX_PATH]; path(p, "sub"); SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL); RemoveDirectoryA(p);
    RemoveDirectoryA(dir);
}

int main(void)
{
    char tmp[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmp, tmp));
    snprintf(dir, sizeof dir, "%sw1045-%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    test_attrib();
    test_redirect();
    test_dir();
    test_find_bad_name();
    test_full_path();
    test_sparse();
    test_tmpdir();
    cleanup();
    if (fails) { printf("wave_1045: %d failures\n", fails); return 1; }
    printf("WAVE_1045 OK\n");
    return 0;
}
