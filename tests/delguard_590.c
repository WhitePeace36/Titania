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
        "rd /s /q \"\"", "rd /s /q \" \"", "rd /s /q \"%NOPE%\"", "rd /s /q \"...\"",
        "del /q /f \"\"", "del /q /f \"%NOPE%\"", "del /s /q /f \" \"", "del /q /f \"...\"", "del /q /f \". .\"", "del /s /q /f \"...\"",
        "rd /s /q \"@\\up\\a\\over\"", "del /s /q /f \"@\\up\\a\\over\\*\"",   /* host names that would lead out of it */
    };
    for (size_t i = 0; i < sizeof blank / sizeof *blank; i++) { bat(blank[i]); canaries(__LINE__, blank[i]); }

    /* rev-590 follow-up: rd /s must not clear FILE_ATTRIBUTE_READONLY on a host-protected subdirectory before tt_host_protected runs */
    CHECK(SetFileAttributesA(in("var\\home\\u"), FILE_ATTRIBUTE_READONLY));
    bat("rd /s /q \"@\\var\\home\"");
    CHECK((GetFileAttributesA(in("var\\home\\u")) & FILE_ATTRIBUTE_READONLY) != 0);
    SetFileAttributesA(in("var\\home\\u"), FILE_ATTRIBUTE_NORMAL);
    canaries(__LINE__, "rd /s on parent of read-only $HOME");
    /* and rd /s still removes a normal read-only tree */
    tree("go");
    CHECK(SetFileAttributesA(in("go\\f.txt"), FILE_ATTRIBUTE_READONLY));
    CHECK(SetFileAttributesA(in("go\\sub"), FILE_ATTRIBUTE_READONLY));
    CHECK(SetFileAttributesA(in("go"), FILE_ATTRIBUTE_READONLY));
    CHECK(bat("rd /s /q T:\\go") == 0 && !here("go"));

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
    /* rev-590 follow-up (L2): SHFileOperation FO_DELETE unlinks a file symlink without clearing the target's read-only attribute */
    put("keep\\ro_shfo.txt");
    CHECK(SetFileAttributesA(in("keep\\ro_shfo.txt"), FILE_ATTRIBUTE_READONLY));
    CreateDirectoryA(in("go"), NULL);
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep\\ro_shfo.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(shop(FO_DELETE, "T:\\go", NULL) == 0 && !here("go"));
    CHECK((GetFileAttributesA(in("keep\\ro_shfo.txt")) & FILE_ATTRIBUTE_READONLY) != 0);
    SetFileAttributesA(in("keep\\ro_shfo.txt"), FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(in("keep\\ro_shfo.txt"));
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
static HRESULT delete_file_fso(const char *path, VARIANT_BOOL force)
{
    WCHAR w[MAX_PATH * 2];
    MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH * 2);
    BSTR b = SysAllocString(w);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL))(*(void ***)fso)[23])(fso, b, force);   /* IFileSystem::DeleteFile */
    SysFreeString(b);
    return hr;
}
static HRESULT delete_folder_force(const char *path, VARIANT_BOOL force)
{
    WCHAR w[MAX_PATH * 2];
    MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH * 2);
    BSTR b = SysAllocString(w);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL))(*(void ***)fso)[24])(fso, b, force);   /* IFileSystem::DeleteFolder */
    SysFreeString(b);
    return hr;
}
static HRESULT delete_folder(const char *path) { return delete_folder_force(path, VARIANT_TRUE); }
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
    /* rev-590 follow-up: 6-char \\?\T: and \\.\T: verbatim drive roots (without trailing \) must also be refused */
    CHECK(FAILED(delete_folder("\\\\?\\T:"))); canaries(__LINE__, "DeleteFolder \\\\?\\T:");
    CHECK(FAILED(delete_folder("\\\\.\\T:"))); canaries(__LINE__, "DeleteFolder \\\\.\\T:");
    CHECK(FAILED(delete_folder("\\\\?\\T:\\"))); canaries(__LINE__, "DeleteFolder \\\\?\\T:\\");
    CHECK(FAILED(delete_folder("\\\\.\\T:\\"))); canaries(__LINE__, "DeleteFolder \\\\.\\T:\\");
    CHECK(FAILED(delete_folder(in("var\\home\\u")))); canaries(__LINE__, "DeleteFolder $HOME");
    CHECK(FAILED(delete_folder("T:\\var"))); canaries(__LINE__, "DeleteFolder above $HOME");
    CHECK(FAILED(delete_folder("C:\\users\\ttguard"))); canaries(__LINE__, "DeleteFolder of a profile");
    CHECK(FAILED(delete_folder(in("canary.txt")))); canaries(__LINE__, "DeleteFolder of a file");
    delete_folder(in("up\\a\\over")); canaries(__LINE__, "DeleteFolder over");
    /* L5: Force flag on DeleteFile and DeleteFolder (and symlink target RO bit preservation) */
    put("ro_fso.txt");
    CHECK(SetFileAttributesA(in("ro_fso.txt"), FILE_ATTRIBUTE_READONLY));
    CHECK(FAILED(delete_file_fso(in("ro_fso.txt"), VARIANT_FALSE)) && here("ro_fso.txt"));
    CHECK(CreateSymbolicLinkA(in("ro_fso_lnk"), "ro_fso.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(delete_file_fso(in("ro_fso_lnk"), VARIANT_TRUE) == S_OK && !here("ro_fso_lnk"));
    CHECK((GetFileAttributesA(in("ro_fso.txt")) & FILE_ATTRIBUTE_READONLY) != 0);
    CHECK(delete_file_fso(in("ro_fso.txt"), VARIANT_TRUE) == S_OK && !here("ro_fso.txt"));
    tree("go");
    CHECK(SetFileAttributesA(in("go\\f.txt"), FILE_ATTRIBUTE_READONLY));
    CHECK(FAILED(delete_folder_force(in("go"), VARIANT_FALSE)) && here("go\\f.txt"));
    CHECK(delete_folder_force(in("go"), VARIANT_TRUE) == S_OK && !here("go"));
    /* a tree goes, its link to another folder as a link */
    tree("go");
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(delete_folder(in("go")) == S_OK && !here("go")); canaries(__LINE__, "DeleteFolder of a tree with a link");
    CHECK(CreateSymbolicLinkA(in("lnk"), "keep", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(delete_folder("T:\\lnk") == S_OK && !here("lnk")); canaries(__LINE__, "DeleteFolder of a link");
    IUnknown_Release(fso);
    CoUninitialize();
}

/* L6: IFileOperation routes through SHFileOperationW (refuses $HOME / drive roots, safely deletes non-empty trees with links) */
DEFINE_GUID(CLSID_FileOp590, 0x3ad05575, 0x8857, 0x4850, 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09);
DEFINE_GUID(IID_IFileOp590,  0x947aab5f, 0x0a5c, 0x4c13, 0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8);
DEFINE_GUID(IID_IShellIt590, 0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
typedef struct {
    const void *const *lpVtbl;
    ULONG ref;
    WCHAR path[MAX_PATH * 2];
} MockShellItem590;
static HRESULT WINAPI msi_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IShellIt590)) {
        *out = self;
        ((MockShellItem590 *)self)->ref++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msi_addref(void *self) { return ++((MockShellItem590 *)self)->ref; }
static ULONG WINAPI msi_release(void *self) { return --((MockShellItem590 *)self)->ref; }
static HRESULT WINAPI msi_bind(void *self, void *pbc, REFIID bhid, REFIID riid, void **ppv)
{ (void)self; (void)pbc; (void)bhid; (void)riid; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_parent(void *self, void **ppsi)
{ (void)self; if (ppsi) *ppsi = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_name(void *self, DWORD sigdn, WCHAR **ppsz)
{
    MockShellItem590 *m = (MockShellItem590 *)self;
    if (!ppsz) return E_POINTER;
    if (sigdn != 0x80058000u /* SIGDN_FILESYSPATH */) { *ppsz = NULL; return E_NOTIMPL; }
    size_t sz = (wcslen(m->path) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(sz);
    if (!p) { *ppsz = NULL; return E_OUTOFMEMORY; }
    memcpy(p, m->path, sz);
    *ppsz = p;
    return S_OK;
}
static HRESULT WINAPI msi_attr(void *self, DWORD mask, DWORD *out)
{ (void)self; (void)mask; if (out) *out = 0; return S_OK; }
static HRESULT WINAPI msi_cmp(void *self, void *other, DWORD hint, int *order)
{ (void)self; (void)other; (void)hint; if (order) *order = 0; return S_OK; }
static const void *const msi_vtbl[8] = {
    (const void *)msi_qi, (const void *)msi_addref, (const void *)msi_release,
    (const void *)msi_bind, (const void *)msi_parent, (const void *)msi_name,
    (const void *)msi_attr, (const void *)msi_cmp
};
static HRESULT ifo_delete_ex(const char *path, DWORD flags, BOOL use_mock)
{
    IUnknown *fo = NULL, *si = NULL;
    MockShellItem590 mock = { msi_vtbl, 1, {0} };
    HRESULT hr = CoCreateInstance(&CLSID_FileOp590, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOp590, (void **)&fo);
    if (hr != S_OK || !fo) return hr;
    /* IFileOperation vtable: 5 = SetOperationFlags, 18 = DeleteItem, 21 = PerformOperations */
    if (flags) hr = ((HRESULT (WINAPI *)(void *, DWORD))(*(void ***)fo)[5])(fo, flags);
    if (hr == S_OK) {
        if (use_mock) {
            MultiByteToWideChar(CP_ACP, 0, path, -1, mock.path, MAX_PATH * 2);
            si = (IUnknown *)&mock;
        } else {
            HRESULT (WINAPI *pCreateItem)(LPCWSTR, void *, REFIID, void **) =
                (void *)GetProcAddress(LoadLibraryA("shell32.dll"), "SHCreateItemFromParsingName");
            if (!pCreateItem) { IUnknown_Release(fo); return E_FAIL; }
            WCHAR w[MAX_PATH * 2];
            MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH * 2);
            hr = pCreateItem(w, NULL, &IID_IShellIt590, (void **)&si);
        }
    }
    if (hr == S_OK && si) {
        hr = ((HRESULT (WINAPI *)(void *, void *, void *))(*(void ***)fo)[18])(fo, si, NULL);
        if (hr == S_OK) hr = ((HRESULT (WINAPI *)(void *))(*(void ***)fo)[21])(fo);
        if (!use_mock) IUnknown_Release(si);
    }
    IUnknown_Release(fo);
    return hr;
}
static HRESULT ifo_delete(const char *path) { return ifo_delete_ex(path, 0, FALSE); }
static void test_ifileop(void)
{
    CoInitialize(NULL);
    CHECK(FAILED(ifo_delete(in("var\\home\\u")))); canaries(__LINE__, "IFileOperation DeleteItem $HOME");
    CHECK(FAILED(ifo_delete("T:\\"))); canaries(__LINE__, "IFileOperation DeleteItem T:\\");
    tree("go");
    CHECK(CreateSymbolicLinkA(in("go\\lnk"), "..\\keep", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(ifo_delete(in("go")) == S_OK && !here("go")); canaries(__LINE__, "IFileOperation DeleteItem tree with link");
    /* rev-601 M2: \\?\ and //?/ verbatim paths must not be rejected by wildcard check, while wildcards after prefix still are */
    put("verb_ifo.txt");
    CHECK(ifo_delete_ex("\\\\?\\T:\\verb_ifo.txt", 0, TRUE) == S_OK && !here("verb_ifo.txt"));
    put("verb_ifo2.txt");
    CHECK(ifo_delete_ex("//?/T:/verb_ifo2.txt", 0, TRUE) == S_OK && !here("verb_ifo2.txt"));
    CHECK(ifo_delete_ex("\\\\?\\T:\\bad*wild.txt", 0, TRUE) == E_INVALIDARG);
    CHECK(FAILED(ifo_delete_ex("\\\\?\\T:\\", 0, TRUE))); canaries(__LINE__, "IFileOperation DeleteItem \\\\?\\T:\\");
    /* rev-601 M1/L1: FOF_WANTMAPPINGHANDLE and FOF_WANTNUKEWARNING are stripped so delete stays non-interactive */
    put("nuke_ifo.txt");
    CHECK(ifo_delete_ex(in("nuke_ifo.txt"), FOF_ALLOWUNDO | FOF_WANTMAPPINGHANDLE | FOF_WANTNUKEWARNING, FALSE) == S_OK && !here("nuke_ifo.txt"));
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
    test_ifileop();
    if (!fails) printf("DELGUARD PASS\n");
    return fails != 0;
}
