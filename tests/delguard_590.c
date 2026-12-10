/* Deletes that must not reach the user's files, and those that must still work: cmd's rd /s, del and ren, advpack's
 * DelNode, scrrun's DeleteFolder, SHFileOperation, the patterns of FindFirstFile and NtQueryDirectoryFile.
 * Run by tests/delguard_590.sh only: argv[1] is its private folder, which drive T: is as well, with a fake $HOME in
 * var\home\u. Nothing outside it is ever named, and without it nothing is deleted. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include "cli_run.h"
#include <shellapi.h>
#include <ole2.h>
#include <winternl.h>

static char D[MAX_PATH];   /* the private folder, Z:\...\titania-test-delguard */
static char pbuf[8][MAX_PATH * 2];
/* a path in the private folder */
static char *in(const char *rel)
{
    static int k;
    char *p = pbuf[k++ & 7];
    snprintf(p, sizeof pbuf[0], "%s\\%s", D, rel);
    return p;
}
static BOOL here(const char *rel) { return GetFileAttributesA(in(rel)) != INVALID_FILE_ATTRIBUTES; }
static void put(const char *rel) { write_file(in(rel), "x", 1); }
/* rel with a file, a folder and a file in that */
static void tree(const char *rel)
{
    char s[MAX_PATH];
    CreateDirectoryA(in(rel), NULL);
    snprintf(s, sizeof s, "%s\\f.txt", rel); put(s);
    snprintf(s, sizeof s, "%s\\sub", rel); CreateDirectoryA(in(s), NULL);
    snprintf(s, sizeof s, "%s\\sub\\g.txt", rel); put(s);
}
/* one line in a batch file, where %NOPE% is nothing; @ in it is the private folder */
static int bat(const char *line)
{
    char text[4096], cmd[MAX_PATH * 2];
    int n = snprintf(text, sizeof text, "@echo off\r\nset NOPE=\r\n");
    for (; *line; line++) n += snprintf(text + n, sizeof text - n, *line == '@' ? "%s" : "%.1s", *line == '@' ? D : line);
    n += snprintf(text + n, sizeof text - n, "\r\n");
    write_file(in("run.bat"), text, n);
    snprintf(cmd, sizeof cmd, "C:\\windows\\system32\\cmd.exe /c \"%s\"", in("run.bat"));
    return run(cmd);
}
static void canaries(int line, const char *what)
{
    static const char *const all[] = { "canary.txt", "var\\home\\u\\canary.txt", "up\\canary.txt", "keep\\canary.txt", "docs\\canary.txt" };
    for (int i = 0; i < 5; i++) if (!here(all[i])) { printf("FAIL line %d: %s deleted %s\n", line, what, all[i]); fails++; put(all[i]); }
}

static int shop(UINT func, const char *from, const char *to)
{
    char f[MAX_PATH * 2] = {0}, t[MAX_PATH * 2] = {0};
    strcpy(f, from);
    if (to) strcpy(t, to);
    SHFILEOPSTRUCTA s = { .wFunc = func, .pFrom = f, .pTo = to ? t : NULL, .fFlags = FOF_NO_UI };
    return SHFileOperationA(&s);
}

static void test_cmd(void)
{
    /* with "Access is denied." */
    static const char *const refused[] = {
        "rd /s /q \"T:%NOPE%\\\"", "rd /s /q T:\\", "del /s /q /f \"T:%NOPE%\\*\"", "del /q /f T:\\*.*", "del /s /q /f T:\\canary.txt",
        "rd /s /q \"@\\var\\home\\u\"", "rd /s /q \"@\\var\\home\\u\\\"", "rd /s /q \"@\\VAR\\Home\\U\\.\"", "rd /s /q \"@\\var\\home\"", "rd /s /q \"@\\var\"",
        "rd /s /q \"T:\\var\\home\"", "rd /s /q \"\\\\?\\@\\var\\home\\u\"",
        "del /s /q /f \"@\\var\\home\\u\\*\"", "del /q /f \"@\\var\\home\\u\"", "del /q /f \"@\\var\\home\\u\\*.*\"", "move /y \"T:%NOPE%\\*\" \"@\\keep\"",
        "rd /s /q C:\\users\\ttguard", "rd /s /q C:\\users\\ttguard\\Documents", "del /s /q /f C:\\users\\ttguard\\*", "del /q /f C:\\users\\ttguard\\Documents\\*",
    };
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        bat(refused[i]);
        if (!strstr(err, "Access is denied")) { printf("FAIL: not refused: %s\n  out: [%s]\n  err: [%s]\n", refused[i], out, err); fails++; }
        canaries(__LINE__, refused[i]);
    }
    /* nothing is not the current directory (keep) */
    static const char *const blank[] = {
        "rd /s /q \"\"", "rd /s /q \" \"", "rd /s /q \"%NOPE%\"", "rd /s /q \"...\"", "del /q /f \"\"", "del /q /f \"%NOPE%\"", "del /s /q /f \" \"",
        "rd /s /q \"@\\up\\a\\over\"", "del /s /q /f \"@\\up\\a\\over\\*\"",   /* host names that would lead out of it */
    };
    for (size_t i = 0; i < sizeof blank / sizeof *blank; i++) { bat(blank[i]); canaries(__LINE__, blank[i]); }

    /* what programs do in their own folders goes on */
    tree("go"); CHECK(bat("rd /s /q \"%NOPE%T:\\go\"") == 0 && !here("go"));
    tree("go"); CHECK(bat("rd /s /q \"@\\go\\\"") == 0 && !here("go"));
    tree("var\\home\\u\\go"); CHECK(bat("rd /s /q \"@\\var\\home\\u\\go\"") == 0 && !here("var\\home\\u\\go"));
    tree("go"); CHECK(bat("del /s /q \"T:\\go\\*\"") == 0 && here("go\\sub") && !here("go\\f.txt") && !here("go\\sub\\g.txt"));
    put("go\\h.txt"); CHECK(bat("del /q \"@\\go\\*.*\"") == 0 && here("go\\sub") && !here("go\\h.txt"));
    put("go\\h.txt"); CHECK(bat("cd /d \"@\\go\"& del /q *.*& cd ..& rd /s /q go") == 0 && !here("go"));
    put("one.tmp"); CHECK(bat("del /q T:\\*.tmp") == 0 && !here("one.tmp"));
    put("var\\home\\u\\two.txt"); CHECK(bat("del /q \"@\\var\\home\\u\\two.txt\"") == 0 && !here("var\\home\\u\\two.txt"));
    CreateDirectoryA(in("go"), NULL); CHECK(bat("rd \"@\\go\"") == 0 && !here("go"));
    CHECK(bat("md \"%TEMP%\\tt590\\a\"& echo x>\"%TEMP%\\tt590\\a\\b.txt\"& rd /s /q \"%TEMP%\\tt590\"& if exist \"%TEMP%\\tt590\" exit /b 9") == 0);
    canaries(__LINE__, "a delete beside it");
}

/* [ ] are plain characters of a name */
static void test_brackets(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h;
    CreateDirectoryA(in("br"), NULL);
    put("br\\a[1].txt"); put("br\\a1.txt"); put("br\\s[x].dat"); put("br\\sx.dat"); put("br\\sy.dat");
    h = FindFirstFileA(in("br\\a[1].txt"), &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "a[1].txt") && !FindNextFileA(h, &fd));
    FindClose(h);
    h = FindFirstFileA(in("br\\?[*"), &fd);
    int n = 0;
    if (h != INVALID_HANDLE_VALUE) do n += fd.cFileName[1] == '[' ? 1 : 100; while (FindNextFileA(h, &fd));
    FindClose(h);
    CHECK(n == 2);
    CHECK(FindFirstFileA(in("br\\[a]1.txt"), &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(FindFirstFileA(in("br\\a[1-9].txt"), &fd) == INVALID_HANDLE_VALUE);

    NTSTATUS (NTAPI *query)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    h = CreateFileA(in("br"), GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    struct { ULONG next, index, len; WCHAR name[260]; } names;
    IO_STATUS_BLOCK io;
    UNICODE_STRING mask = { 16, 16, (WCHAR *)L"S[X].DAT" };
    memset(&names, 0, sizeof names);
    CHECK(query(h, NULL, NULL, NULL, &io, &names, sizeof names, 12 /* FileNamesInformation */, TRUE, &mask, TRUE) == 0);
    CHECK(names.len == 16 && !wcsncmp(names.name, L"s[x].dat", 8));
    CHECK(query(h, NULL, NULL, NULL, &io, &names, sizeof names, 12, TRUE, NULL, FALSE) == (NTSTATUS)0x80000006 /* STATUS_NO_MORE_FILES */);
    CloseHandle(h);

    CHECK(bat("del /q \"@\\br\\a[1].txt\"") == 0 && !here("br\\a[1].txt") && here("br\\a1.txt"));
    CHECK(bat("ren \"@\\br\\s[x].dat\" r.dat") == 0 && here("br\\r.dat") && !here("br\\s[x].dat") && here("br\\sx.dat"));
    CHECK(bat("rd /s /q \"@\\br\"") == 0 && !here("br"));
}

/* no listing has a name with a separator in it (over holds two such folders), and what it has is nobody else's */
static void test_host_names(void)
{
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH * 2], b[8];
    MultiByteToWideChar(CP_ACP, 0, in("up\\a\\over\\*"), -1, pat, MAX_PATH * 2);
    HANDLE h = FindFirstFileW(pat, &fd);
    CHECK(h != INVALID_HANDLE_VALUE);
    do CHECK(fd.cFileName[0] && !wcspbrk(fd.cFileName, L"/\\")); while (FindNextFileW(h, &fd));
    FindClose(h);
    /* the decoder itself: overlong, cut off and stray bytes are U+FFFD, the rest is as it was */
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xC0\xAF", 2, b, 8) >= 1 && b[0] == 0xFFFD);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xE0\x80\xAF", 3, b, 8) >= 1 && b[0] == 0xFFFD);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xF0\x80\x80\xAF", 4, b, 8) >= 1 && b[0] == 0xFFFD);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80z", 10, b, 8) == 5 && b[0] == 0xE9 && b[1] == 0x20AC && b[2] == 0xD83D && b[3] == 0xDE00 && b[4] == 'z');
}

static void test_fileop(void)
{
    char v[MAX_PATH * 2];
    CHECK(shop(FO_DELETE, "T:\\*", NULL) == ERROR_ACCESS_DENIED); canaries(__LINE__, "SHFileOperation T:\\*");
    CHECK(shop(FO_DELETE, "T:\\", NULL) == 0x74 /* DE_ROOTDIR */); canaries(__LINE__, "SHFileOperation T:\\");
    CHECK(shop(FO_DELETE, "C:\\users\\ttguard\\Documents\\*", NULL) == ERROR_ACCESS_DENIED); canaries(__LINE__, "SHFileOperation Documents\\*");
    tree("go"); CHECK(shop(FO_DELETE, "T:\\go\\*", NULL) == 0 && here("go") && !here("go\\f.txt") && !here("go\\sub"));
    /* T:\ contains fake $HOME (var\home\u): SHFileOperation refuses any wildcard directly in an ancestor of $HOME,
     * while narrow wildcards inside a normal folder (T:\go\*.tmp) still work. */
    put("x.tmp"); CHECK(shop(FO_DELETE, "T:\\*.tmp", NULL) == ERROR_ACCESS_DENIED && here("x.tmp"));
    DeleteFileA(in("x.tmp"));
    put("go\\x.tmp"); CHECK(shop(FO_DELETE, "T:\\go\\*.tmp", NULL) == 0 && !here("go\\x.tmp"));
    /* an explicit \\?\ name is that name: never x, or the folder, beside "x." and " " */
    static const char *const odd[] = { "go\\x.", "go\\...", "go\\ ", "go\\sub\\.." };
    put("go\\x"); CreateDirectoryA(in("go\\sub"), NULL);
    for (int i = 0; i < 4; i++) {
        snprintf(v, sizeof v, "\\\\?\\%s", in(odd[i]));
        CHECK(shop(FO_DELETE, v, NULL) == 0x7C /* DE_INVALIDFILES */);
        CHECK(shop(FO_COPY, in("canary.txt"), v) == ERROR_INVALID_NAME);
        CHECK(here("go\\x") && here("go\\sub"));
    }
    snprintf(v, sizeof v, "\\\\?\\%s", in("go\\x"));
    CHECK(shop(FO_DELETE, v, NULL) == 0 && !here("go\\x"));
    /* L1: \\.\ source with a host name ending in a dot reaches that file, not its neighbour */
    put("go\\x");
    snprintf(v, sizeof v, "\\\\?\\%s", in("go\\x."));
    HANDLE hf = CreateFileA(v, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CHECK(shop(FO_DELETE, "\\\\.\\T:\\go", NULL) == 0 && !here("go"));
    canaries(__LINE__, "SHFileOperation");
}

static void test_delnode(void)
{
    static const char *const refused[] = { "var\\home\\u", "var\\home\\u\\", "var\\home", "var", "up\\a\\over" };
    HRESULT (WINAPI *del)(LPCSTR, DWORD) = (void *)GetProcAddress(LoadLibraryA("advpack.dll"), "DelNodeA");
    CHECK(del != NULL);
    if (!del) return;
    for (int i = 0; i < 5; i++) { if (i < 4) CHECK(del(in(refused[i]), 0) == E_FAIL); else del(in(refused[i]), 0); canaries(__LINE__, refused[i]); }
    CHECK(del("T:\\", 0) == E_FAIL);
    CHECK(del("T:\\var\\home", 0) == E_FAIL); canaries(__LINE__, "DelNode T:");
    CHECK(del("C:\\users\\ttguard", 0) == E_FAIL); canaries(__LINE__, "DelNode of a profile");
    tree("go"); CHECK(del("T:\\go", 0) == S_OK && !here("go"));
    tree("var\\home\\u\\go"); CHECK(del(in("var\\home\\u\\go"), 0) == S_OK && !here("var\\home\\u\\go"));
    /* L2: deleting a file symlink never clears the target's read-only attribute (DelNode and rd /s) */
    put("keep\\ro.txt");
    CHECK(SetFileAttributesA(in("keep\\ro.txt"), FILE_ATTRIBUTE_READONLY));
    CreateDirectoryA(in("go"), NULL);
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep\\ro.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(del("T:\\go", 0) == S_OK && !here("go"));
    CHECK((GetFileAttributesA(in("keep\\ro.txt")) & FILE_ATTRIBUTE_READONLY) != 0);
    CreateDirectoryA(in("go"), NULL);
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep\\ro.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(bat("rd /s /q T:\\go") == 0 && !here("go"));
    CHECK((GetFileAttributesA(in("keep\\ro.txt")) & FILE_ATTRIBUTE_READONLY) != 0);
    SetFileAttributesA(in("keep\\ro.txt"), FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(in("keep\\ro.txt"));
    canaries(__LINE__, "DelNode");
}

DEFINE_GUID(CLSID_Fso, 0x0D43FE01, 0xF093, 0x11CF, 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);
DEFINE_GUID(IID_Fso3, 0x2A0B9D10, 0x4B87, 0x11D3, 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
static IUnknown *fso;
static HRESULT delete_folder(const char *path)
{
    WCHAR w[MAX_PATH * 2];
    MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH * 2);
    BSTR b = SysAllocString(w);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL))(*(void ***)fso)[24])(fso, b, VARIANT_TRUE);   /* IFileSystem::DeleteFolder */
    SysFreeString(b);
    return hr;
}
static void test_scrrun(void)
{
    const HRESULT none = (HRESULT)0x800A004C;   /* path not found */
    CoInitialize(NULL);
    HRESULT hr = CoCreateInstance(&CLSID_Fso, NULL, CLSCTX_INPROC_SERVER, &IID_Fso3, (void **)&fso);
    CHECK(hr == S_OK && fso);
    if (hr != S_OK || !fso) return;
    CHECK(delete_folder(in("keep\\")) == none); canaries(__LINE__, "DeleteFolder keep\\");
    CHECK(delete_folder(in("keep/")) == none); canaries(__LINE__, "DeleteFolder keep/");
    CHECK(delete_folder("T:\\") == none); canaries(__LINE__, "DeleteFolder T:\\");
    CHECK(FAILED(delete_folder("T:"))); canaries(__LINE__, "DeleteFolder T:");
    CHECK(FAILED(delete_folder(in("var\\home\\u")))); canaries(__LINE__, "DeleteFolder $HOME");
    CHECK(FAILED(delete_folder("T:\\var"))); canaries(__LINE__, "DeleteFolder above $HOME");
    CHECK(FAILED(delete_folder("C:\\users\\ttguard"))); canaries(__LINE__, "DeleteFolder of a profile");
    CHECK(FAILED(delete_folder(in("canary.txt")))); canaries(__LINE__, "DeleteFolder of a file");
    delete_folder(in("up\\a\\over")); canaries(__LINE__, "DeleteFolder over");
    /* a tree goes, its link to another folder as a link */
    tree("go");
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(delete_folder(in("go")) == S_OK && !here("go")); canaries(__LINE__, "DeleteFolder of a tree with a link");
    CHECK(CreateSymbolicLinkA(in("lnk"), "keep", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(delete_folder("T:\\lnk") == S_OK && !here("lnk")); canaries(__LINE__, "DeleteFolder of a link");
    IUnknown_Release(fso);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2 || strlen(argv[1]) > 180 || !strstr(argv[1], "\\titania-test-delguard")) { printf("FAIL: only run by tests/delguard_590.sh\n"); return 1; }
    strcpy(D, argv[1]);
    put("mark");
    if (!here("canary.txt") || GetFileAttributesA("T:\\mark") == INVALID_FILE_ATTRIBUTES || !DeleteFileA(in("mark")) ||
        GetFileAttributesA("T:\\mark") != INVALID_FILE_ATTRIBUTES || !here("var\\home\\u\\canary.txt") || !SetCurrentDirectoryA(in("keep"))) {
        printf("FAIL: T: is not the private folder %s\n", D);
        return 1;
    }
    test_cmd();
    test_brackets();
    test_host_names();
    test_fileop();
    test_delnode();
    test_scrrun();
    if (!fails) printf("DELGUARD PASS\n");
    return fails != 0;
}
