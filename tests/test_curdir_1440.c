/* The current directory and names of paths.
 * argv: race   (with cwd_race.so) two threads change the current directory at the same moment, or one is suspended or ended in the middle:
 *              GetCurrentDirectory, relative names and new processes agree on the folder (bug CRR-3: files of the wrong folder were read)
 *       names  GetDriveType of a volume name (CRR-4), GetShortPathName of names with a point or blank at the end and of \\?\GLOBALROOT (CRR-5)
 *       child  tells by its exit code which folder it was started in */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); } } while (0)
static WCHAR base[MAX_PATH], self[MAX_PATH];
static const WCHAR *in(const WCHAR *d, const WCHAR *n) { static WCHAR b[8][MAX_PATH]; static int i; WCHAR *r = b[i++ & 7]; swprintf(r, MAX_PATH, L"%ls\\%ls", d, n); return r; }
static BOOL put(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    return h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL) && CloseHandle(h);
}

/* ---- race ---- */
enum { NOWHERE, HELD, OTHER };
static int by_name(void)   /* the folder GetCurrentDirectory names */
{
    WCHAR c[MAX_PATH] = L"";
    GetCurrentDirectoryW(MAX_PATH, c);
    const WCHAR *leaf = wcsrchr(c, '\\');
    return !leaf ? NOWHERE : !wcscmp(leaf, L"\\held_1440") ? HELD : !wcscmp(leaf, L"\\other_1440") ? OTHER : NOWHERE;
}
static int by_file(void)   /* the folder a relative name leads to */
{
    char t[8] = ""; DWORD n = 0;
    HANDLE h = CreateFileW(L"which.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NOWHERE;
    ReadFile(h, t, sizeof t - 1, &n, NULL); CloseHandle(h);
    return !strcmp(t, "held") ? HELD : !strcmp(t, "other") ? OTHER : NOWHERE;
}
static int by_child(void)   /* the folder a new process is in, if both ways agree there */
{
    WCHAR cl[MAX_PATH + 16]; STARTUPINFOW si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    swprintf(cl, MAX_PATH + 16, L"\"%ls\" child", self);
    if (!CreateProcessW(self, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NOWHERE;
    WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)code;
}
static BOOL with_kernel32(const WCHAR *d) { return SetCurrentDirectoryW(d); }
static BOOL with_kernel32_a(const WCHAR *d) { char a[MAX_PATH]; return WideCharToMultiByte(CP_ACP, 0, d, -1, a, MAX_PATH, NULL, NULL) && SetCurrentDirectoryA(a); }
static BOOL with_ntdll(const WCHAR *d)
{
    UNICODE_STRING u = { (USHORT)(wcslen(d) * 2), (USHORT)(wcslen(d) * 2 + 2), (WCHAR *)d };
    return !((NTSTATUS (WINAPI *)(const UNICODE_STRING *))(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "RtlSetCurrentDirectory_U"))(&u);
}
static BOOL with_ucrt(const WCHAR *d) { return !((int (__cdecl *)(const WCHAR *))(void *)GetProcAddress(LoadLibraryW(L"ucrtbase"), "_wchdir"))(d); }
static BOOL with_msvcrt(const WCHAR *d)
{
    char a[MAX_PATH];
    return WideCharToMultiByte(CP_ACP, 0, d, -1, a, MAX_PATH, NULL, NULL) && !((int (__cdecl *)(const char *))(void *)GetProcAddress(LoadLibraryW(L"msvcrt"), "_chdir"))(a);
}
typedef struct { BOOL (*set)(const WCHAR *); const WCHAR *to; BOOL ok; volatile LONG back; } Change;
static DWORD WINAPI changer(void *arg) { Change *c = arg; c->ok = c->set(c->to); InterlockedExchange(&c->back, 1); return 0; }
static WCHAR held[MAX_PATH], other[MAX_PATH], go[MAX_PATH], inside[MAX_PATH];
static HANDLE start_held(Change *c)   /* a thread that is in the middle of its change */
{
    DeleteFileW(go); DeleteFileW(inside);
    CHECK(SetCurrentDirectoryW(other) && by_name() == OTHER && by_file() == OTHER, "before");
    c->to = held; c->ok = FALSE; c->back = 0;
    HANDLE t = CreateThread(NULL, 0, changer, c, 0, NULL);
    for (int i = 0; i < 5000 && GetFileAttributesW(inside) == INVALID_FILE_ATTRIBUTES; i++) Sleep(1);
    CHECK(GetFileAttributesW(inside) != INVALID_FILE_ATTRIBUTES, "the thread is not held: no cwd_race.so?");
    return t;
}
static DWORD WINAPI release_soon(void *arg) { (void)arg; Sleep(100); put(go, ""); return 0; }
static void race(void)
{
    static const struct { const char *name; BOOL (*set)(const WCHAR *); } ways[] = {
        { "SetCurrentDirectoryW", with_kernel32 }, { "SetCurrentDirectoryA", with_kernel32_a }, { "RtlSetCurrentDirectory_U", with_ntdll },
        { "ucrtbase _wchdir", with_ucrt }, { "msvcrt _chdir", with_msvcrt } };
    wcscpy(held, in(base, L"held_1440")); wcscpy(other, in(base, L"other_1440"));
    wcscpy(go, in(held, L"go")); wcscpy(inside, in(held, L"in"));
    CHECK(CreateDirectoryW(held, NULL) && CreateDirectoryW(other, NULL) && put(in(held, L"which.txt"), "held") && put(in(other, L"which.txt"), "other"), "folders");
    for (int i = 0; i < 5; i++) {
        Change a = { .set = ways[i].set }, b = { .set = ways[i].set, .to = other };
        HANDLE t[2] = { start_held(&a) };
        t[1] = CreateThread(NULL, 0, changer, &b, 0, NULL);
        CHECK(by_name() != NOWHERE && by_file() != NOWHERE && !a.back, "%s: a relative name waits for a change that is under way", ways[i].name);
        WaitForSingleObject(t[1], 150);   /* it may have to wait for the first one, but it is the last caller */
        CHECK(put(go, ""), "go");
        CHECK(WaitForMultipleObjects(2, t, TRUE, 20000) == WAIT_OBJECT_0 && a.ok && b.ok, "%s: %d %d", ways[i].name, a.ok, b.ok);
        const int n = by_name(), f = by_file(), c = i ? OTHER : by_child();
        CHECK(n == OTHER && f == OTHER && c == OTHER, "%s: GetCurrentDirectory says %d, a relative name leads to %d, a new process is in %d (1 first, 2 last caller)", ways[i].name, n, f, c);
        CloseHandle(t[0]); CloseHandle(t[1]);
    }
    for (int end = 0; end < 2; end++) {   /* the thread is suspended, then ended, in the middle */
        Change a = { .set = with_kernel32 };
        HANDLE t = start_held(&a), r = CreateThread(NULL, 0, release_soon, NULL, 0, NULL);
        if (end) CHECK(TerminateThread(t, 0) && WaitForSingleObject(t, 20000) == WAIT_OBJECT_0, "TerminateThread");
        else CHECK(SuspendThread(t) == 0, "SuspendThread");
        CONTEXT x = { .ContextFlags = CONTEXT_CONTROL };
        if (!end) CHECK(GetThreadContext(t, &x), "GetThreadContext");   /* it has stopped */
        int n = by_name(), f = by_file();
        CHECK(n == f && n != NOWHERE, "%s: GetCurrentDirectory says %d, a relative name leads to %d", end ? "ended" : "suspended", n, f);
        CHECK(SetCurrentDirectoryW(other), "another thread");
        if (!end) CHECK(ResumeThread(t) == 1 && WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && a.ok, "ResumeThread");
        n = by_name(); f = by_file();
        CHECK(n == OTHER && f == OTHER, "%s, then another change: GetCurrentDirectory says %d, a relative name leads to %d", end ? "ended" : "suspended", n, f);
        WaitForSingleObject(r, INFINITE); CloseHandle(r); CloseHandle(t);
    }
    const WCHAR *full = in(base, L"full_1440");   /* no descriptor is left: it works all the same */
    CHECK(CreateDirectoryW(full, NULL) && put(in(full, L"which.txt"), "held"), "full");
    WCHAR now[MAX_PATH] = L"";
    CHECK(SetCurrentDirectoryW(full) && GetCurrentDirectoryW(MAX_PATH, now) && !wcscmp(now, full) && by_file() == HELD, "no descriptor: %ls", now);
    SetCurrentDirectoryW(L"C:\\");
    CHECK(DeleteFileW(in(full, L"which.txt")) && RemoveDirectoryW(full), "full: left over");
    DeleteFileW(go); DeleteFileW(inside); DeleteFileW(in(held, L"which.txt")); DeleteFileW(in(other, L"which.txt"));
    CHECK(RemoveDirectoryW(held) && RemoveDirectoryW(other), "left over");
}

/* ---- names ---- */
static void drive_types(void)
{
    WCHAR v[MAX_PATH], w[MAX_PATH]; char a[MAX_PATH];
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", v, MAX_PATH), "C:");
    /* run16/p9_sweep182_win26100_{x64,x86}.tsv: q1440.volume.plain.GetDriveTypeW.volume_root OK 3 */
    CHECK(GetDriveTypeW(v) == DRIVE_FIXED, "%ls: %u", v, GetDriveTypeW(v));
    WideCharToMultiByte(CP_ACP, 0, v, -1, a, MAX_PATH, NULL, NULL);
    CHECK(GetDriveTypeA(a) == DRIVE_FIXED, "%s: %u", a, GetDriveTypeA(a));
    /* the same files: q1440.volume.anonymous.GetDriveTypeW.volume_root OK 1 */
    CHECK(ImpersonateAnonymousToken(GetCurrentThread()), "ImpersonateAnonymousToken");
    const UINT anonymous = GetDriveTypeW(v);
    CHECK(RevertToSelf() && anonymous == DRIVE_NO_ROOT_DIR && GetDriveTypeW(v) == DRIVE_FIXED, "anonymous: %u", anonymous);
    HANDLE h = FindFirstVolumeW(w, MAX_PATH);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstVolumeW");
    do {
        WCHAR root[MAX_PATH] = L""; DWORD n;
        CHECK(GetVolumePathNamesForVolumeNameW(w, root, MAX_PATH, &n), "%ls", w);
        if (*root) CHECK(GetDriveTypeW(w) == GetDriveTypeW(root), "%ls: %u, %ls: %u", w, GetDriveTypeW(w), root, GetDriveTypeW(root));
    } while (FindNextVolumeW(h, w, MAX_PATH));
    FindVolumeClose(h);
    v[wcslen(v) - 1] = 0;   /* as before: no root without its backslash, no volume without a drive */
    CHECK(GetDriveTypeW(v) == DRIVE_NO_ROOT_DIR, "%ls: %u", v, GetDriveTypeW(v));
    CHECK(GetDriveTypeW(L"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\") == DRIVE_NO_ROOT_DIR, "unknown volume");
}
static void short_names(void)
{
    static const struct { const WCHAR *name, *leaf; } rows[] = {
        /* run17/p16_sweep208_win26100_{x64,x86}.tsv: q1440.paths.GetShortPathNameW.file, .file_with_point, .file_with_blank: last_part */
        { L"f.txt", L"f.txt" }, { L"f.txt.", L"f.txt." }, { L"f.txt ", L"f.txt " },
        { L"a long name.text", NULL }, { L"a long name.text.", NULL }, { L"F.TXT. .", NULL } };   /* the result leads to the file */
    WCHAR s[MAX_PATH];
    CHECK(put(in(base, L"f.txt"), "12345") && put(in(base, L"a long name.text"), "12345"), "files");
    for (int i = 0; i < 6; i++) {
        *s = 0;
        const DWORD n = GetShortPathNameW(in(base, rows[i].name), s, MAX_PATH);
        const WCHAR *leaf = wcsrchr(s, '\\');
        WIN32_FILE_ATTRIBUTE_DATA d = { 0 };
        CHECK(n && n == wcslen(s) && leaf && (!rows[i].leaf || !wcscmp(leaf + 1, rows[i].leaf)), "\"%ls\": \"%ls\"", rows[i].name, s);
        CHECK(GetFileAttributesExW(s, GetFileExInfoStandard, &d) && d.nFileSizeLow == 5, "\"%ls\": \"%ls\" leads nowhere", rows[i].name, s);
    }
    DeleteFileW(in(base, L"f.txt")); DeleteFileW(in(base, L"a long name.text"));
    /* a name that has a short one gives it, whatever is written behind it (CDR-1) */
    const WCHAR *folder = in(base, L"A long folder"), *file = in(folder, L"long file name");
    CHECK(CreateDirectoryW(folder, NULL) && put(file, "12345"), "folder");
    static const WCHAR *const both[] = { L"A long folder\\long file name", L"A long folder\\long file name.", L"A long folder\\long file name ", L"A long folder.\\long file name", L"A long folder.\\long file name." };
    for (int i = 0; i < 5; i++) {
        *s = 0;
        CHECK(GetShortPathNameW(in(base, both[i]), s, MAX_PATH) && wcslen(s) > 17 && !wcscmp(s + wcslen(s) - 18, L"\\ALONGF~1\\LONGFI~1"), "\"%ls\": \"%ls\"", both[i], s);
    }
    CHECK(DeleteFileW(file) && RemoveDirectoryW(folder), "folder: left over");
    static const WCHAR *const same[] = { L"C:\\windows.", L"C:\\windows.\\system32", L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\windows",
        L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\windows\\system32" };
    for (int i = 0; i < 4; i++) {
        *s = 0;
        CHECK(GetShortPathNameW(same[i], s, MAX_PATH) && !_wcsicmp(s, same[i]) && GetFileAttributesW(s) != INVALID_FILE_ATTRIBUTES, "%ls: %ls", same[i], s);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "child")) { const int n = by_name(); return n == by_file() ? n : NOWHERE; }
    WCHAR t[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, t);
    swprintf(base, MAX_PATH, L"%lscd%lu", t, GetCurrentProcessId());   /* a name that is its own short name */
    CHECK(CreateDirectoryW(base, NULL), "%ls", base);
    if (!strcmp(what, "race")) race();
    else if (!strcmp(what, "names")) { drive_types(); short_names(); }
    else CHECK(0, "race or names");
    CHECK(RemoveDirectoryW(base), "%ls: left over", base);
    if (!fails) puts("TEST_CURDIR_1440 OK");
    return fails != 0;
}
