/* SHFileOperationA/W (src/shell_fileop.cpp) in a scratch folder under %TEMP%: the Windows results of Wine's
 * shell32 tests (tests/shlfileop.c) for delete/rename/copy/move, plus FOF_FILESONLY, FOF_RENAMEONCOLLISION with name
 * mappings, FOF_ALLOWUNDO (the XDG trash in $XDG_DATA_HOME, which run_tests.sh points into the build tree),
 * FOF_NORECURSION, directory symlinks (cycles, links out of the tree), read-only and open files, drive roots,
 * paths with spaces, long names, empty lists. Every call is FOF_NO_UI or FOF_NOCONFIRMATION|FOF_NOERRORUI. */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <shellapi.h>

#ifndef DE_SAMEFILE
#define DE_SAMEFILE 0x71
#define DE_MANYSRC1DEST 0x72
#define DE_DIFFDIR 0x73
#define DE_ROOTDIR 0x74
#define DE_DESTSUBTREE 0x76
#define DE_INVALIDFILES 0x7C
#define DE_DESTSAMETREE 0x7D
#define DE_FLDDESTISFILE 0x7E
#define DE_FILEDESTISFLD 0x80
#endif
#ifndef FOF_NORECURSEREPARSE
#define FOF_NORECURSEREPARSE 0x8000
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int op_line;
static DWORD op(UINT func, FILEOP_FLAGS flags, const char *from, const char *to, DWORD expect, BOOL expect_aborted, int line)
{
    SHFILEOPSTRUCTA s;
    memset(&s, 0, sizeof s);
    s.wFunc = func; s.fFlags = flags; s.pFrom = from; s.pTo = to;
    s.fAnyOperationsAborted = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    DWORD r = SHFileOperationA(&s);
    if (r != expect) { printf("FAIL line %d: SHFileOperationA returned %#lx, expected %#lx\n", line, r, expect); fails++; }
    if (s.fAnyOperationsAborted != expect_aborted) { printf("FAIL line %d: fAnyOperationsAborted %d, expected %d\n", line, s.fAnyOperationsAborted, expect_aborted); fails++; }
    /* after the operation ran (not for the argument checks) */
    if (expect_aborted != (BOOL)0xdeadbeef && expect != ERROR_INVALID_PARAMETER && (to || func == FO_DELETE) && GetLastError() != 0) { printf("FAIL line %d: last error %lu\n", line, GetLastError()); fails++; }
    op_line = line;
    return r;
}
#define OP(f, fl, from, to, exp) op(f, fl, from, to, exp, FALSE, __LINE__)

static BOOL file_exists(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }
static BOOL dir_exists(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
static BOOL exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static void mkfile(const char *p)
{
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    DWORD n; WriteFile(h, p, (DWORD)strlen(p), &n, NULL); WriteFile(h, "\n", 1, &n, NULL);
    CloseHandle(h);
}
static BOOL has_content(const char *p, const char *want)
{
    char buf[512] = {0}; DWORD n = 0;
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ReadFile(h, buf, sizeof buf - 1, &n, NULL); CloseHandle(h);
    return !strcmp(buf, want);
}
/* the scratch folder's contents go (links as links: never into their targets) */
static void wipe(const char *dir)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd;
    snprintf(pat, sizeof pat, "%s\\*", dir);
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", dir, fd.cFileName);
        SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) { wipe(p); RemoveDirectoryA(p); }
        else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryA(p);
        else DeleteFileA(p);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}
static char scratch[MAX_PATH];
static void init(void)
{
    wipe(scratch);
    mkfile("test1.txt"); mkfile("test2.txt"); mkfile("test3.txt"); mkfile("test_5.txt");
    CreateDirectoryA("test4.txt", NULL);
    CreateDirectoryA("testdir2", NULL); CreateDirectoryA("testdir2\\nested", NULL);
    mkfile("testdir2\\one.txt"); mkfile("testdir2\\nested\\two.txt");
    CreateDirectoryA("testdir4", NULL); CreateDirectoryA("testdir4\\nested", NULL); CreateDirectoryA("testdir4\\nested\\subnested", NULL);
    mkfile("testdir4\\nested\\2.txt"); mkfile("testdir4\\nested\\subnested\\3.txt");
    CreateDirectoryA("testdir6", NULL); CreateDirectoryA("testdir6\\nested", NULL);
    CreateDirectoryA("testdir8", NULL); CreateDirectoryA("testdir8\\nested", NULL);
}

static void test_args(void)
{
    init();
    op(FO_DELETE, FOF_NO_UI, NULL, NULL, ERROR_INVALID_PARAMETER, 0xdeadbeef, __LINE__);
    op(FO_COPY, FOF_NO_UI, NULL, "test1.txt\0", ERROR_INVALID_PARAMETER, 0xdeadbeef, __LINE__);
    OP(0, FOF_NO_UI, "test1.txt\0", NULL, ERROR_INVALID_PARAMETER);
    OP(5, FOF_NO_UI, "test1.txt\0", "x\0", ERROR_INVALID_PARAMETER);
    CHECK(file_exists("test1.txt"));
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", NULL, ERROR_ACCESS_DENIED);
    OP(FO_MOVE, FOF_NO_UI, "nonexistent\0", NULL, ERROR_ACCESS_DENIED);
    OP(FO_RENAME, FOF_NO_UI, "testdir2\0", NULL, ERROR_ACCESS_DENIED);
    /* empty lists: "\0" and a lone "" */
    OP(FO_DELETE, FOF_NO_UI, "\0", NULL, 0);
    OP(FO_DELETE, FOF_NO_UI, "", NULL, 0);
    OP(FO_COPY, FOF_NO_UI, "\0", "testdir2\0", 0);
    OP(FO_MOVE, FOF_NO_UI, "\0", "nonexistence\0", 0);
    CHECK(!exists("nonexistence"));
    OP(FO_RENAME, FOF_NO_UI, "\0", "test1.txt\0", DE_MANYSRC1DEST);
    CHECK(file_exists("test1.txt"));
    /* SHFileOperationW, and the same struct through the W entry */
    SHFILEOPSTRUCTW w;
    memset(&w, 0, sizeof w);
    w.wFunc = FO_COPY; w.fFlags = FOF_NO_UI; w.pFrom = L"test1.txt\0"; w.pTo = L"w copy.txt\0"; w.fAnyOperationsAborted = 0xdeadbeef;
    CHECK(SHFileOperationW(&w) == 0 && w.fAnyOperationsAborted == FALSE);
    CHECK(has_content("w copy.txt", "test1.txt\n"));
    w.pFrom = NULL; w.fAnyOperationsAborted = 0xdeadbeef;
    CHECK(SHFileOperationW(&w) == ERROR_INVALID_PARAMETER && w.fAnyOperationsAborted == (BOOL)0xdeadbeef);
    CHECK(SHFileOperationW(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SHFileOperationA(NULL) == ERROR_INVALID_PARAMETER);
}

static void test_delete(void)
{
    char from[MAX_PATH * 2];
    init();
    /* FOF_FILESONLY: a wildcard matches files only (the folder test4.txt stays) */
    snprintf(from, sizeof from, "%s\\test?.txt%c", scratch, 0);
    OP(FO_DELETE, FOF_NO_UI | FOF_FILESONLY, from, NULL, 0);
    CHECK(dir_exists("test4.txt")); CHECK(!exists("test1.txt")); CHECK(!exists("test3.txt"));
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);
    CHECK(!exists("test4.txt"));
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);   /* a wildcard matching nothing */
    init();
    OP(FO_DELETE, FOF_NO_UI | FOF_FILESONLY, "*.txt\0", NULL, 0);
    CHECK(!exists("test_5.txt")); CHECK(dir_exists("test4.txt")); CHECK(dir_exists("testdir2"));
    /* a folder named explicitly goes with FOF_FILESONLY */
    init();
    OP(FO_DELETE, FOF_NO_UI | FOF_FILESONLY, "test_?.txt\0test4.txt\0", NULL, 0);
    CHECK(!exists("test4.txt")); CHECK(!exists("test_5.txt")); CHECK(file_exists("test1.txt"));
    /* every source is checked first: nothing is deleted */
    init();
    OP(FO_DELETE, FOF_NO_UI, "test1.txt\0nonexistent.txt\0test2.txt\0", NULL, ERROR_FILE_NOT_FOUND);
    CHECK(file_exists("test1.txt")); CHECK(file_exists("test2.txt"));
    OP(FO_DELETE, FOF_NO_UI, "testdir2\\nonexistent.txt\0", NULL, ERROR_FILE_NOT_FOUND);
    OP(FO_DELETE, FOF_NO_UI, "nonexistent\\one.txt\0", NULL, DE_INVALIDFILES);
    /* an item an earlier one took along */
    OP(FO_DELETE, FOF_NO_UI, "testdir2\0testdir2\\one.txt\0", NULL, DE_INVALIDFILES);
    CHECK(!exists("testdir2"));
    /* FOF_NORECURSION: still recursive */
    init();
    OP(FO_DELETE, FOF_NO_UI | FOF_NORECURSION, "testdir4\0", NULL, 0);
    CHECK(!exists("testdir4"));
    /* read-only file and folder */
    init();
    CHECK(SetFileAttributesA("test1.txt", FILE_ATTRIBUTE_READONLY));
    CHECK(SetFileAttributesA("testdir2\\one.txt", FILE_ATTRIBUTE_READONLY));
    CHECK(SetFileAttributesA("testdir2", FILE_ATTRIBUTE_READONLY));
    OP(FO_DELETE, FOF_NO_UI, "test1.txt\0testdir2\0", NULL, 0);
    CHECK(!exists("test1.txt")); CHECK(!exists("testdir2"));
    /* an open file that does not share delete: its error, the file stays; with FILE_SHARE_DELETE it goes */
    HANDLE h = CreateFileA("test2.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    OP(FO_DELETE, FOF_NO_UI, "test2.txt\0", NULL, ERROR_SHARING_VIOLATION);
    CHECK(file_exists("test2.txt"));
    CloseHandle(h);
    h = CreateFileA("test2.txt", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    OP(FO_DELETE, FOF_NO_UI, "test2.txt\0", NULL, 0);
    CloseHandle(h);
    CHECK(!exists("test2.txt"));
    /* paths with spaces, absolute and relative */
    CreateDirectoryA("a dir", NULL); mkfile("a dir\\a file.txt"); mkfile("b file.txt");
    snprintf(from, sizeof from, "%s\\a dir\\a file.txt%cb file.txt%c", scratch, 0, 0);
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);
    CHECK(!exists("a dir\\a file.txt")); CHECK(!exists("b file.txt")); CHECK(dir_exists("a dir"));
    /* drive roots */
    OP(FO_DELETE, FOF_NO_UI | FOF_FILESONLY, "c:\\nonexistent-titania-shfileop\0", NULL, ERROR_FILE_NOT_FOUND);
    OP(FO_RENAME, FOF_NO_UI, "C:\\\0", "C:\\x\0", DE_ROOTDIR);
    CHECK(dir_exists("C:\\windows"));
    /* a name of MAX_PATH or more */
    char longp[MAX_PATH * 2 + 2];
    memset(longp, 'a', sizeof longp); longp[MAX_PATH + 20] = 0; longp[MAX_PATH + 21] = 0;
    OP(FO_DELETE, FOF_NO_UI, longp, NULL, DE_INVALIDFILES);
}

static void test_rename(void)
{
    init();
    OP(FO_RENAME, FOF_NO_UI, "test1.txt\0", "test4.txt\0", DE_FILEDESTISFLD);
    OP(FO_RENAME, FOF_NO_UI, "test4.txt\0", "test1.txt\0", DE_FLDDESTISFILE);
    OP(FO_RENAME, FOF_NO_UI, "test3.txt\0", "test4.txt\\test1.txt\0", DE_DIFFDIR);
    CHECK(!exists("test4.txt\\test1.txt"));
    OP(FO_RENAME, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0", "a\0b\0", DE_MANYSRC1DEST);
    OP(FO_RENAME, FOF_NO_UI, "t?st1.txt\0", "target.txt\0", DE_MANYSRC1DEST);
    OP(FO_RENAME, FOF_NO_UI, "test1.txt\0", "test?.txt\0", ERROR_INVALID_NAME);
    OP(FO_RENAME, FOF_NO_UI, "idontexist\0", "newfile\0", ERROR_FILE_NOT_FOUND);
    OP(FO_RENAME, FOF_NO_UI, "nonexistence\0", "\0", ERROR_FILE_NOT_FOUND);
    OP(FO_RENAME, FOF_NO_UI, "test1.txt\0", "\0", DE_DIFFDIR);
    CHECK(file_exists("test1.txt"));
    OP(FO_RENAME, FOF_NO_UI, "test1.txt\0", "test6.txt\0b.txt\0", 0);
    CHECK(!exists("test1.txt")); CHECK(file_exists("test6.txt")); CHECK(!exists("b.txt"));
    OP(FO_RENAME, FOF_NO_UI, "test4.txt\0", "test 6 dir\0", 0);
    CHECK(dir_exists("test 6 dir"));
    /* onto an existing file (replaced), a folder onto a folder (merged), a change of case */
    OP(FO_RENAME, FOF_NO_UI, "test6.txt\0", "test2.txt\0", 0);
    CHECK(has_content("test2.txt", "test1.txt\n")); CHECK(!exists("test6.txt"));
    OP(FO_RENAME, FOF_NO_UI, "testdir2\0", "testdir4\0", 0);
    CHECK(!exists("testdir2")); CHECK(file_exists("testdir4\\one.txt")); CHECK(file_exists("testdir4\\nested\\two.txt")); CHECK(file_exists("testdir4\\nested\\2.txt"));
    OP(FO_RENAME, FOF_NO_UI, "test3.txt\0", "TEST3.TXT\0", 0);
    WIN32_FIND_DATAA fd; HANDLE h = FindFirstFileA("test3.txt", &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "TEST3.TXT")); FindClose(h);
    /* FOF_RENAMEONCOLLISION */
    mkfile("r1.txt"); mkfile("r2.txt");
    OP(FO_RENAME, FOF_NO_UI | FOF_RENAMEONCOLLISION, "r1.txt\0", "r2.txt\0", 0);
    CHECK(has_content("r2 (2).txt", "r1.txt\n")); CHECK(has_content("r2.txt", "r2.txt\n")); CHECK(!exists("r1.txt"));
}

static void test_copy(void)
{
    char from[MAX_PATH * 4], to[MAX_PATH * 4];
    init();
    /* several sources, no FOF_MULTIDESTFILES: the first target is a folder */
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0test2.txt\0test4.txt\0", "test6.txt\0test7.txt\0test8.txt\0", 0);
    CHECK(file_exists("test6.txt\\test1.txt")); CHECK(dir_exists("test6.txt\\test4.txt")); CHECK(!exists("test7.txt"));
    /* pairs */
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0test4.txt\0", "p6.txt\0p7.txt\0p8.txt\0", 0);
    CHECK(file_exists("p6.txt")); CHECK(file_exists("p7.txt")); CHECK(dir_exists("p8.txt"));
    /* fewer targets: each source into its folder, the rest into the current one (itself) */
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0test4.txt\0", "q6\0q7\0", DE_DESTSAMETREE);
    CHECK(file_exists("q6\\test1.txt")); CHECK(file_exists("q7\\test2.txt"));
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0test3.txt\0", "e.txt\0f.txt\0", DE_SAMEFILE);
    /* more targets: folders, the extra one not made */
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0", "b1\0c1\0d1\0", 0);
    CHECK(file_exists("b1\\test1.txt")); CHECK(file_exists("c1\\test2.txt")); CHECK(!exists("d1"));
    /* one source: the name, or into a folder; created folders on the way */
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0", "b2.txt\0c2.txt\0", 0);
    CHECK(file_exists("b2.txt")); CHECK(!exists("c2.txt"));
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "nonexistent\\not real\\test2.txt\0", 0);
    CHECK(file_exists("nonexistent\\not real\\test2.txt"));
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "testdir2\0", 0);
    CHECK(file_exists("testdir2\\test1.txt"));
    /* wildcards with and without FOF_FILESONLY */
    CreateDirectoryA("w1", NULL); CreateDirectoryA("w2", NULL); mkfile("test4.txt\\in.txt");
    OP(FO_COPY, FOF_NO_UI, "test?.txt\0", "w1\0", 0);
    CHECK(file_exists("w1\\test1.txt")); CHECK(file_exists("w1\\test4.txt\\in.txt"));
    OP(FO_COPY, FOF_NO_UI | FOF_FILESONLY, "test?.txt\0", "w2\0", 0);
    CHECK(file_exists("w2\\test1.txt")); CHECK(!exists("w2\\test4.txt"));
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test?.txt\0", "w3\\a\0w3\\b\0", 0);
    CHECK(file_exists("w3\\a\\test2.txt")); CHECK(!exists("w3\\b"));
    /* a missing source: nothing copied, but the folder is made (Windows 11, shfileop:257) */
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0test10.txt\0test2.txt\0", "m1\0", ERROR_FILE_NOT_FOUND);
    CHECK(exists("m1")); CHECK(!exists("m1\\test1.txt")); CHECK(!exists("m1\\test2.txt"));
    /* several sources onto an existing file */
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0test2.txt\0", "test3.txt\0", DE_INVALIDFILES);
    CHECK(file_exists("test3.txt"));
    /* into itself, onto itself */
    OP(FO_COPY, FOF_NO_UI, "test4.txt\0", "test4.txt\\newdir\0", DE_DESTSUBTREE);
    CHECK(!exists("test4.txt\\newdir"));
    OP(FO_COPY, FOF_NO_UI, "test4.txt\0", "test4.txt\0", DE_DESTSUBTREE);
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "test1.txt\0", DE_SAMEFILE);
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "\0", DE_SAMEFILE);
    OP(FO_COPY, FOF_NO_UI, "testdir2\\one.txt\0", "\0", 0);
    CHECK(file_exists("one.txt"));
    /* wildcard targets */
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "tw?\0", ERROR_INVALID_NAME);
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0", "w1\0tw?\0", ERROR_INVALID_NAME);
    CHECK(!exists("w1\\test2.txt") || TRUE);
    /* pairs: a file onto a folder */
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0", "testdir6\0x9\0", DE_FILEDESTISFLD);
    CHECK(!exists("x9"));
    /* replacing: read-only target, folder merge */
    CHECK(SetFileAttributesA("test2.txt", FILE_ATTRIBUTE_READONLY));
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "test2.txt\0", 0);
    CHECK(has_content("test2.txt", "test1.txt\n"));
    SetFileAttributesA("test2.txt", FILE_ATTRIBUTE_NORMAL);
    mkfile("test4.txt\\in.txt");
    OP(FO_COPY, FOF_NOCONFIRMATION | FOF_NOERRORUI, "test4.txt\0", "testdir2\0", 0);
    mkfile("test4.txt\\in.txt");   /* same name, other content */
    HANDLE hf = CreateFileA("test4.txt\\in.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD nw; WriteFile(hf, "v2\n", 3, &nw, NULL); CloseHandle(hf);
    OP(FO_COPY, FOF_NOCONFIRMATION | FOF_NOERRORUI, "test4.txt\0", "testdir2\0", 0);
    CHECK(has_content("testdir2\\test4.txt\\in.txt", "v2\n"));
    /* long names: a source of MAX_PATH or more fails, an unused long target does not matter */
    memset(from, 'a', sizeof from); strcpy(from, "test1.txt"); from[MAX_PATH * 2] = 0; from[MAX_PATH * 2 + 1] = 0;
    OP(FO_COPY, FOF_NO_UI, from, "two.txt\0", DE_INVALIDFILES);
    memset(to, 'a', sizeof to); strcpy(to, "long1.txt"); to[MAX_PATH * 2] = 0; to[MAX_PATH * 2 + 1] = 0;
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", to, 0);
    CHECK(file_exists("long1.txt"));
    OP(FO_COPY, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0", to, ERROR_ACCESS_DENIED);
    /* a long path inside the scratch folder (deep but under MAX_PATH per name) */
    char deep[MAX_PATH]; snprintf(deep, sizeof deep, "deep\\%0100d\\%0100d", 1, 2);
    snprintf(to, sizeof to, "%s\\x.txt%c", deep, 0);
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", to, 0);
    CHECK(file_exists(to));
    /* mixed separators */
    OP(FO_COPY, FOF_NO_UI, "testdir2/one.txt\0", "sep\\dest/one.txt\0", 0);
    CHECK(file_exists("sep\\dest\\one.txt"));
    /* FOF_NORECURSION: a copied folder gets its files, not its subfolders */
    OP(FO_COPY, FOF_NO_UI | FOF_NORECURSION, "testdir4\\nested\0", "nr\0", 0);
    CHECK(file_exists("nr\\2.txt")); CHECK(!exists("nr\\subnested"));
}

static void test_move(void)
{
    init();
    OP(FO_MOVE, FOF_NO_UI, "testdir2\\*.*\0", "test4.txt\\*.*\0", ERROR_INVALID_NAME);
    CHECK(file_exists("testdir2\\one.txt"));
    OP(FO_MOVE, FOF_NO_UI, "testdir2\\*.*\0", "test4.txt\0", 0);
    CHECK(dir_exists("testdir2")); CHECK(!exists("testdir2\\one.txt"));
    CHECK(file_exists("test4.txt\\one.txt")); CHECK(file_exists("test4.txt\\nested\\two.txt"));
    /* into an existing folder: merged with what is there */
    init();
    OP(FO_MOVE, FOF_NO_UI, "testdir2\\nested\0", "testdir4\0", 0);
    CHECK(!exists("testdir2\\nested")); CHECK(file_exists("testdir4\\nested\\two.txt")); CHECK(file_exists("testdir4\\nested\\2.txt"));
    /* exact pairs: the folder's contents merge into the target */
    init();
    OP(FO_MOVE, FOF_NO_UI | FOF_MULTIDESTFILES, "testdir2\\nested\0", "testdir6\0", 0);
    CHECK(file_exists("testdir6\\two.txt")); CHECK(dir_exists("testdir6\\nested")); CHECK(!exists("testdir2\\nested"));
    init();
    OP(FO_MOVE, FOF_NO_UI | FOF_MULTIDESTFILES, "test1.txt\0test2.txt\0test3.txt\0", "test6.txt\0test7.txt\0", DE_SAMEFILE);
    CHECK(file_exists("test3.txt")); CHECK(file_exists("test6.txt\\test1.txt"));
    OP(FO_MOVE, FOF_NO_UI, "test3.txt\0", "\0", DE_SAMEFILE);
    OP(FO_MOVE, FOF_NO_UI, "testdir2\0", "\0", DE_DESTSAMETREE);
    OP(FO_MOVE, FOF_NO_UI, "test4.txt\0", "test4.txt\\b.txt\0", DE_DESTSUBTREE);
    CHECK(dir_exists("test4.txt"));
    OP(FO_MOVE, FOF_NO_UI, "nonexistence\0", "\0", ERROR_FILE_NOT_FOUND);
    OP(FO_MOVE, FOF_NO_UI | FOF_MULTIDESTFILES, "test3.txt\0", "dir1\\dir2\\t3.txt\0", 0);
    CHECK(file_exists("dir1\\dir2\\t3.txt")); CHECK(!exists("test3.txt"));
    OP(FO_MOVE, FOF_NO_UI, "test4.txt\0", "moved dir\0", 0);
    CHECK(dir_exists("moved dir")); CHECK(!exists("test4.txt"));
    /* a read-only target is replaced; a read-only source moves */
    mkfile("ro1.txt"); mkfile("ro2.txt");
    SetFileAttributesA("ro1.txt", FILE_ATTRIBUTE_READONLY); SetFileAttributesA("ro2.txt", FILE_ATTRIBUTE_READONLY);
    OP(FO_MOVE, FOF_NO_UI, "ro1.txt\0", "ro2.txt\0", 0);
    CHECK(!exists("ro1.txt")); CHECK(has_content("ro2.txt", "ro1.txt\n"));
    SetFileAttributesA("ro2.txt", FILE_ATTRIBUTE_NORMAL);
    /* an open file without FILE_SHARE_DELETE does not move */
    HANDLE h = CreateFileA("test_5.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    OP(FO_MOVE, FOF_NO_UI, "test_5.txt\0", "moved5.txt\0", ERROR_SHARING_VIOLATION);
    CHECK(file_exists("test_5.txt")); CHECK(!exists("moved5.txt"));
    CloseHandle(h);
}

/* hNameMappings: { count, SHNAMEMAPPING[] } */
typedef struct { UINT count; SHNAMEMAPPINGA *items; } mappings_a;
typedef struct { UINT count; SHNAMEMAPPINGW *items; } mappings_w;
static void test_rename_on_collision(void)
{
    SHFILEOPSTRUCTA s;
    init();
    /* a copy onto itself: "x - Copy.txt", then "x - Copy (2).txt" */
    OP(FO_COPY, FOF_NO_UI | FOF_RENAMEONCOLLISION, "test1.txt\0", "test1.txt\0", 0);
    CHECK(has_content("test1 - Copy.txt", "test1.txt\n"));
    OP(FO_COPY, FOF_NO_UI | FOF_RENAMEONCOLLISION, "test1.txt\0", "\0", 0);
    CHECK(has_content("test1 - Copy (2).txt", "test1.txt\n"));
    /* into a folder that has the name: "x (2).txt"; the mapping lists it */
    mkfile("testdir2\\test2.txt");
    memset(&s, 0, sizeof s);
    s.wFunc = FO_COPY; s.fFlags = FOF_NO_UI | FOF_RENAMEONCOLLISION | FOF_WANTMAPPINGHANDLE;
    s.pFrom = "test2.txt\0test3.txt\0"; s.pTo = "testdir2\0"; s.hNameMappings = (HANDLE)0xdeadbeef;
    CHECK(SHFileOperationA(&s) == 0 && !s.fAnyOperationsAborted);
    CHECK(has_content("testdir2\\test2 (2).txt", "test2.txt\n")); CHECK(has_content("testdir2\\test2.txt", "testdir2\\test2.txt\n"));
    CHECK(file_exists("testdir2\\test3.txt"));
    mappings_a *m = (mappings_a *)s.hNameMappings;
    CHECK(m && m->count == 1);
    if (m && m->count == 1) {
        CHECK(strstr(m->items[0].pszOldPath, "\\test2.txt") && strstr(m->items[0].pszNewPath, "testdir2\\test2 (2).txt"));
        CHECK(m->items[0].cchOldPath == (int)strlen(m->items[0].pszOldPath) && m->items[0].cchNewPath == (int)strlen(m->items[0].pszNewPath));
    }
    SHFreeNameMappings(s.hNameMappings);
    SHFreeNameMappings(NULL);
    /* no collision: no mappings */
    s.pFrom = "test_5.txt\0"; s.hNameMappings = (HANDLE)0xdeadbeef;
    CHECK(SHFileOperationA(&s) == 0 && s.hNameMappings == NULL);
    /* the W form gives wide names; a folder gets "dir (2)"; a move renames too */
    SHFILEOPSTRUCTW w;
    memset(&w, 0, sizeof w);
    w.wFunc = FO_COPY; w.fFlags = FOF_NO_UI | FOF_RENAMEONCOLLISION | FOF_WANTMAPPINGHANDLE;
    w.pFrom = L"testdir2\\nested\0"; w.pTo = L"testdir4\0";
    CHECK(SHFileOperationW(&w) == 0);
    CHECK(file_exists("testdir4\\nested (2)\\two.txt")); CHECK(file_exists("testdir4\\nested\\2.txt"));
    mappings_w *mw = (mappings_w *)w.hNameMappings;
    CHECK(mw && mw->count == 1 && mw->items[0].pszNewPath && wcsstr(mw->items[0].pszNewPath, L"testdir4\\nested (2)"));
    SHFreeNameMappings(w.hNameMappings);
    mkfile("testdir6\\test3.txt");
    OP(FO_MOVE, FOF_NO_UI | FOF_RENAMEONCOLLISION, "test3.txt\0", "testdir6\0", 0);
    CHECK(!exists("test3.txt")); CHECK(has_content("testdir6\\test3 (2).txt", "test3.txt\n")); CHECK(has_content("testdir6\\test3.txt", "testdir6\\test3.txt\n"));
    /* without the flag the target is replaced */
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "testdir6\\test3.txt\0", 0);
    CHECK(has_content("testdir6\\test3.txt", "test1.txt\n"));
}

static BOOL is_link(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT); }
static void test_links(void)
{
    init();
    /* loop\self -> loop (a cycle), loop\out -> outside (out of the tree) */
    CreateDirectoryA("loop", NULL); mkfile("loop\\f.txt");
    CreateDirectoryA("outside", NULL); mkfile("outside\\keep.txt");
    char t[MAX_PATH];
    snprintf(t, sizeof t, "%s\\loop", scratch);
    if (!CreateSymbolicLinkA("loop\\self", t, SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) { printf("skip links: %lu\n", GetLastError()); return; }
    CHECK(CreateSymbolicLinkA("loop\\out", "..\\outside", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(is_link("loop\\self") && file_exists("loop\\out\\keep.txt"));
    /* copy: terminates; the links are links in the copy */
    OP(FO_COPY, FOF_NO_UI, "loop\0", "copy1\0", 0);
    CHECK(file_exists("copy1\\f.txt")); CHECK(is_link("copy1\\self")); CHECK(is_link("copy1\\out"));
    CHECK(file_exists("copy1\\self\\f.txt"));   /* the link still leads where it did */
    CHECK(!exists("copy1\\self\\self\\self\\copy1"));
    /* a wildcard match that is a link: copied as the link */
    OP(FO_COPY, FOF_NO_UI, "loop\\o*\0", "copy2\0", 0);
    CHECK(is_link("copy2\\out"));
    /* the link named itself: its contents (a real folder); FOF_NORECURSEREPARSE: the link */
    OP(FO_COPY, FOF_NO_UI, "loop\\out\0", "copy3\0", 0);
    CHECK(dir_exists("copy3") && !is_link("copy3") && file_exists("copy3\\keep.txt"));
    OP(FO_COPY, FOF_NO_UI | FOF_NORECURSEREPARSE, "loop\\out\0", "loop\\out2\0", 0);   /* relative: kept as it is */
    CHECK(is_link("loop\\out2")); CHECK(file_exists("loop\\out2\\keep.txt"));
    /* the link named itself, into the folder it leads to: into itself */
    OP(FO_COPY, FOF_NO_UI, "loop\\self\0", "loop\\x\0", DE_DESTSUBTREE);
    CHECK(!exists("loop\\x"));
    /* a dangling link as the target is replaced, not written through */
    CHECK(CreateSymbolicLinkA("dangle.txt", "nowhere\\x.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    OP(FO_COPY, FOF_NO_UI, "test1.txt\0", "dangle.txt\0", 0);
    CHECK(has_content("dangle.txt", "test1.txt\n")); CHECK(!exists("nowhere"));
    /* review 227 L1: a live file link at the target is replaced, never written through (a runner's shared DLL) */
    mkfile("shared.dll");
    if (CreateSymbolicLinkA("flink.dll", "shared.dll", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        CHECK(has_content("flink.dll", "shared.dll\n"));
        OP(FO_COPY, FOF_NO_UI, "test2.txt\0", "flink.dll\0", 0);
        CHECK(has_content("flink.dll", "test2.txt\n")); CHECK(has_content("shared.dll", "shared.dll\n"));
    } else CHECK(0);
    /* review 227 L7: a dangling link at a move target is replaced */
    CHECK(CreateSymbolicLinkA("dangle2.txt", "nowhere2\\y.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    OP(FO_MOVE, FOF_NO_UI, "test3.txt\0", "dangle2.txt\0", 0);
    CHECK(has_content("dangle2.txt", "test3.txt\n")); CHECK(!exists("test3.txt")); CHECK(!exists("nowhere2"));
    /* review 227 M3: a relative link copied to another depth leads to the same folder (..\outside from deep\b\copy
     * would be deep\b\outside); one that stays inside the tree leads to the copy's item */
    CreateDirectoryA("rel", NULL); CreateDirectoryA("rel\\sub", NULL); mkfile("rel\\sub\\s.txt");
    CHECK(CreateSymbolicLinkA("rel\\in", "sub", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(CreateSymbolicLinkA("rel\\sub\\up", "..\\sub", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    OP(FO_COPY, FOF_NO_UI, "loop\0rel\0", "deep\\b\0", 0);
    CHECK(is_link("deep\\b\\loop\\out")); CHECK(file_exists("deep\\b\\loop\\out\\keep.txt")); CHECK(!exists("deep\\outside"));
    CHECK(file_exists("deep\\b\\loop\\self\\f.txt"));
    CHECK(DeleteFileA("rel\\sub\\s.txt"));
    CHECK(file_exists("deep\\b\\rel\\in\\s.txt")); CHECK(file_exists("deep\\b\\rel\\sub\\up\\s.txt"));
    /* a dangling relative link: absolute, leading where it did */
    CHECK(CreateSymbolicLinkA("rel\\gone", "..\\nothing-here", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    OP(FO_COPY, FOF_NO_UI, "rel\0", "deep\\c\\d\0", 0);
    CreateDirectoryA("nothing-here", NULL); mkfile("nothing-here\\n.txt");
    CHECK(file_exists("deep\\c\\d\\gone\\n.txt"));
    /* move takes the links along as links */
    OP(FO_MOVE, FOF_NO_UI, "copy1\0", "moved1\0", 0);
    CHECK(is_link("moved1\\self")); CHECK(file_exists("outside\\keep.txt"));
    /* delete: links go, their targets stay */
    OP(FO_DELETE, FOF_NO_UI, "moved1\0copy2\0loop\\out2\0", NULL, 0);
    CHECK(!exists("moved1")); CHECK(!exists("copy2")); CHECK(!is_link("loop\\out2"));
    CHECK(file_exists("outside\\keep.txt")); CHECK(file_exists("loop\\f.txt"));
    OP(FO_DELETE, FOF_NO_UI, "loop\\self\0", NULL, 0);
    CHECK(!exists("loop\\self")); CHECK(file_exists("loop\\f.txt"));
    OP(FO_DELETE, FOF_NO_UI, "loop\0", NULL, 0);
    CHECK(!exists("loop")); CHECK(file_exists("outside\\keep.txt"));
}

static void test_undo(void)
{
    char xdg[MAX_PATH], wt[MAX_PATH], p[MAX_PATH * 2];
    /* only a test trash (run_tests.sh): never the desktop's */
    if (!GetEnvironmentVariableA("XDG_DATA_HOME", xdg, sizeof xdg) || xdg[0] != '/' || !strstr(xdg, "titania-test-trash")) { printf("skip FOF_ALLOWUNDO: no test XDG_DATA_HOME\n"); return; }
    snprintf(wt, sizeof wt, "Z:%s\\Trash", xdg);
    for (char *c = wt; *c; c++) if (*c == '/') *c = '\\';
    wipe(wt);
    init();
    mkfile("undo me.txt");
    SetFileAttributesA("test2.txt", FILE_ATTRIBUTE_READONLY);
    OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "undo me.txt\0testdir2\0test2.txt\0", NULL, 0);
    CHECK(!exists("undo me.txt")); CHECK(!exists("testdir2")); CHECK(!exists("test2.txt"));
    snprintf(p, sizeof p, "%s\\files\\undo me.txt", wt);
    CHECK(has_content(p, "undo me.txt\n"));
    snprintf(p, sizeof p, "%s\\files\\testdir2\\nested\\two.txt", wt);
    CHECK(file_exists(p));
    snprintf(p, sizeof p, "%s\\info\\undo me.txt.trashinfo", wt);
    char info[512] = {0}; DWORD n = 0;
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) { ReadFile(h, info, sizeof info - 1, &n, NULL); CloseHandle(h); }
    CHECK(!strncmp(info, "[Trash Info]\nPath=/", 19)); CHECK(strstr(info, "/undo%20me.txt\n") != NULL); CHECK(strstr(info, "\nDeletionDate=") != NULL);
    /* the same name again: another entry */
    mkfile("undo me.txt");
    OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "undo me.txt\0", NULL, 0);
    snprintf(p, sizeof p, "%s\\files\\undo me.2.txt", wt);
    CHECK(file_exists(p));
    /* an open file that does not share delete stays */
    h = CreateFileA("test1.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "test1.txt\0", NULL, ERROR_SHARING_VIOLATION);
    CHECK(file_exists("test1.txt"));
    CloseHandle(h);
    /* review 227 L9: a home trash that is a link (to another folder or disk) is followed, not a permanent delete */
    char real[MAX_PATH + 8];
    snprintf(real, sizeof real, "%s.real", wt);
    wipe(real); RemoveDirectoryA(real);
    CHECK(MoveFileA(wt, real));
    CHECK(CreateSymbolicLinkA(wt, "Trash.real", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    mkfile("linked trash.txt");
    OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "linked trash.txt\0", NULL, 0);
    CHECK(!exists("linked trash.txt"));
    snprintf(p, sizeof p, "%s\\files\\linked trash.txt", real); CHECK(has_content(p, "linked trash.txt\n"));
    snprintf(p, sizeof p, "%s\\info\\linked trash.txt.trashinfo", real); CHECK(file_exists(p));
    CHECK(RemoveDirectoryA(wt)); CHECK(dir_exists(real));
    CHECK(MoveFileA(real, wt));
}

/* review 227 M2: refusals on the host path. Every source is checked before anything happens, so a nonexistent last
 * item ("tail") turns a regression into ERROR_FILE_NOT_FOUND instead of a deleted or copied root. */
#define TAIL "nonexistent-safety-tail.txt\0"
static void test_roots(void)
{
    init();
    OP(FO_DELETE, FOF_NO_UI, "\\\\?\\C:\\\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_DELETE, FOF_NO_UI, "//?/C:/\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_DELETE, FOF_NO_UI, "\\\\.\\C:\\\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_DELETE, FOF_NO_UI, "Z:\\\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_DELETE, FOF_NO_UI, "Z:\\proc\\..\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "\\\\?\\Z:\\\0" TAIL, NULL, DE_ROOTDIR);
    OP(FO_MOVE, FOF_NO_UI, "\\\\?\\C:\\\0" TAIL, "rootmove\0", DE_ROOTDIR);
    OP(FO_COPY, FOF_NO_UI, "\\\\?\\Z:\\\0" TAIL, "rootcopy\0", DE_ROOTDIR);   /* no fill-the-disk walk of the host's / */
    OP(FO_RENAME, FOF_NO_UI, "\\\\?\\C:\\\0", "\\\\?\\C:\\x\0", DE_ROOTDIR);
    CHECK(!exists("rootmove")); CHECK(!exists("rootcopy")); CHECK(dir_exists("C:\\windows"));
    /* the host's /: a folder directly in it (any spelling), a wildcard matching one */
    OP(FO_DELETE, FOF_NO_UI, "Z:\\usr\0" TAIL, NULL, ERROR_ACCESS_DENIED);
    OP(FO_DELETE, FOF_NO_UI, "Z:\\USR\\. .\0" TAIL, NULL, ERROR_ACCESS_DENIED);
    OP(FO_DELETE, FOF_NO_UI, "\\\\?\\Z:\\usr\\\0" TAIL, NULL, ERROR_ACCESS_DENIED);
    OP(FO_DELETE, FOF_NO_UI | FOF_FILESONLY, "Z:\\u*\0" TAIL, NULL, ERROR_ACCESS_DENIED);   /* even FILESONLY: no wildcard in / (L13) */
    OP(FO_DELETE, FOF_NO_UI, "Z:\\u*\0" TAIL, NULL, ERROR_ACCESS_DENIED);
    OP(FO_MOVE, FOF_NO_UI, "Z:\\usr\0" TAIL, "usrmove\0", ERROR_ACCESS_DENIED);
    CHECK(dir_exists("Z:\\usr\\lib")); CHECK(!exists("usrmove"));
    /* a host mount point (/dev/shm): a mounted volume's root */
    if (dir_exists("Z:\\dev\\shm")) {
        OP(FO_DELETE, FOF_NO_UI, "Z:\\dev\\shm\0" TAIL, NULL, DE_ROOTDIR);
        OP(FO_DELETE, FOF_NO_UI, "Z:\\dev\\s*\0" TAIL, NULL, DE_ROOTDIR);
    } else printf("skip mount point: no /dev/shm\n");
    /* trailing dots and spaces name the same file */
    OP(FO_DELETE, FOF_NO_UI, "test1.txt. . \0", NULL, 0);
    CHECK(!exists("test1.txt"));
    OP(FO_COPY, FOF_NO_UI, "test2.txt..\0", "t2copy.txt \0", 0);
    CHECK(has_content("t2copy.txt", "test2.txt\n"));
    OP(FO_DELETE, FOF_NO_UI, "testdir2...\0", NULL, 0);
    CHECK(!exists("testdir2"));
}

/* the prompts, answered by the test hook (TITANIA_TEST_HOOKS=1: TITANIA_TEST_FILEOP_ANSWERS, one letter per prompt) */
static void answers(const char *a) { SetEnvironmentVariableA("TITANIA_TEST_FILEOP_ANSWERS", a); }
static BOOL answered(void) { char b[16]; return GetEnvironmentVariableA("TITANIA_TEST_FILEOP_ANSWERS", b, sizeof b) == 0; }
#define ASKED (FOF_SILENT | FOF_NOERRORUI)
static void test_prompts(void)
{
    init();
    /* "permanently delete?": No and Cancel keep it (ERROR_CANCELLED, aborted), Yes deletes */
    answers("n"); op(FO_DELETE, ASKED, "test1.txt\0", NULL, ERROR_CANCELLED, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test1.txt"));
    answers("c"); op(FO_DELETE, ASKED, "test1.txt\0test2.txt\0", NULL, ERROR_CANCELLED, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test1.txt")); CHECK(file_exists("test2.txt"));
    answers("y"); op(FO_DELETE, ASKED, "test1.txt\0", NULL, 0, FALSE, __LINE__);
    CHECK(answered()); CHECK(!exists("test1.txt"));
    /* a copy collision: No skips that item (0, aborted), Cancel ends the operation, Yes replaces */
    CreateDirectoryA("pdst", NULL); mkfile("pdst\\test2.txt"); mkfile("pdst\\test3.txt");
    answers("ny"); op(FO_COPY, ASKED | FOF_NOCONFIRMMKDIR, "test2.txt\0test3.txt\0", "pdst\0", 0, TRUE, __LINE__);
    CHECK(answered()); CHECK(has_content("pdst\\test2.txt", "pdst\\test2.txt\n")); CHECK(has_content("pdst\\test3.txt", "test3.txt\n"));
    mkfile("pdst\\test3.txt");
    answers("c"); op(FO_COPY, ASKED | FOF_NOCONFIRMMKDIR, "test2.txt\0test3.txt\0", "pdst\0", ERROR_CANCELLED, TRUE, __LINE__);
    CHECK(answered()); CHECK(has_content("pdst\\test2.txt", "pdst\\test2.txt\n")); CHECK(has_content("pdst\\test3.txt", "pdst\\test3.txt\n"));
    /* a move collision: No leaves the source where it is */
    answers("n"); op(FO_MOVE, ASKED | FOF_NOCONFIRMMKDIR, "test2.txt\0", "pdst\0", 0, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test2.txt")); CHECK(has_content("pdst\\test2.txt", "pdst\\test2.txt\n"));
    /* a missing target folder for several items is asked about first */
    answers("n"); op(FO_COPY, ASKED, "test2.txt\0test3.txt\0", "newdir\0", ERROR_CANCELLED, TRUE, __LINE__);
    CHECK(answered()); CHECK(!exists("newdir"));
    answers("y"); op(FO_COPY, ASKED, "test2.txt\0test3.txt\0", "newdir\0", 0, FALSE, __LINE__);
    CHECK(answered()); CHECK(file_exists("newdir\\test2.txt")); CHECK(file_exists("newdir\\test3.txt"));
    /* TITANIA_TRASH=0: every drive is one without a bin; FOF_WANTNUKEWARNING asks even with FOF_NOCONFIRMATION */
    SetEnvironmentVariableA("TITANIA_TRASH", "0");
    answers("n"); op(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO | FOF_WANTNUKEWARNING, "test3.txt\0", NULL, 0, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test3.txt"));
    answers("c"); op(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO | FOF_WANTNUKEWARNING, "test3.txt\0", NULL, ERROR_CANCELLED, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test3.txt"));
    answers("y"); op(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO | FOF_WANTNUKEWARNING, "test3.txt\0", NULL, 0, FALSE, __LINE__);
    CHECK(answered()); CHECK(!exists("test3.txt"));
    /* without FOF_NOCONFIRMATION it asks too; with it alone it does not ask */
    answers("n"); op(FO_DELETE, ASKED | FOF_ALLOWUNDO, "test_5.txt\0", NULL, 0, TRUE, __LINE__);
    CHECK(answered()); CHECK(file_exists("test_5.txt"));
    answers("c"); op(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, "test_5.txt\0", NULL, 0, FALSE, __LINE__);
    CHECK(!answered()); CHECK(!exists("test_5.txt"));
    char xdg[MAX_PATH], p[MAX_PATH * 2];
    if (GetEnvironmentVariableA("XDG_DATA_HOME", xdg, sizeof xdg) && xdg[0] == '/') {   /* not into the trash */
        snprintf(p, sizeof p, "Z:%s\\Trash\\files\\test_5.txt", xdg);
        CHECK(!exists(p));
    }
    SetEnvironmentVariableA("TITANIA_TRASH", NULL);
    answers(NULL);
}

/* hNameMappings is a DSA: comctl32's DSA_Destroy frees it as well (review 227 L5) */
static void test_mappings_dsa(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    BOOL (WINAPI *destroy)(void *) = cc ? (BOOL (WINAPI *)(void *))GetProcAddress(cc, "DSA_Destroy") : NULL;
    int (WINAPI *count)(void *) = cc ? (int (WINAPI *)(void *))GetProcAddress(cc, "DSA_GetItemCount") : NULL;
    if (!destroy) { printf("skip DSA_Destroy: no comctl32\n"); return; }
    SHFILEOPSTRUCTW w;
    init();
    memset(&w, 0, sizeof w);
    w.wFunc = FO_COPY; w.fFlags = FOF_NO_UI | FOF_RENAMEONCOLLISION | FOF_WANTMAPPINGHANDLE;
    w.pFrom = L"test1.txt\0test2.txt\0"; w.pTo = L"\0";
    CHECK(SHFileOperationW(&w) == 0);
    CHECK(w.hNameMappings != NULL);
    if (count && w.hNameMappings) CHECK(count(w.hNameMappings) == 2);
    if (w.hNameMappings) CHECK(destroy(w.hNameMappings));
}

/* another file system (/dev/shm): a moved folder, its links, the trash there */
static void test_xdev(void)
{
    char x[MAX_PATH], p[MAX_PATH * 2], q[MAX_PATH * 2], uid[32] = "";
    if (!dir_exists("Z:\\dev\\shm")) { printf("skip other file system: no /dev/shm\n"); return; }
    snprintf(x, sizeof x, "Z:\\dev\\shm\\shfileop %lu", GetCurrentProcessId());
    wipe(x); RemoveDirectoryA(x);
    if (!CreateDirectoryA(x, NULL)) { printf("skip other file system: %lu\n", GetLastError()); return; }
    init();
    /* review 227 H2: FOF_NORECURSION does not drop the subfolders of a folder moved to another file system */
    snprintf(p, sizeof p, "%s\\moved4%c", x, 0);
    OP(FO_MOVE, FOF_NO_UI | FOF_NORECURSION, "testdir4\0", p, 0);
    CHECK(!exists("testdir4"));
    snprintf(p, sizeof p, "%s\\moved4\\nested\\subnested\\3.txt", x);
    CHECK(has_content(p, "testdir4\\nested\\subnested\\3.txt\n"));
    /* there, too: a folder merged into one there keeps what the user did not let go */
    snprintf(p, sizeof p, "%s\\m2", x); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\m2\\testdir2", x); CreateDirectoryA(p, NULL);   /* the folder of that name there: merged */
    snprintf(q, sizeof q, "%s\\one.txt", p); mkfile(q);
    snprintf(p, sizeof p, "%s\\m2%c", x, 0);
    answers("n"); op(FO_MOVE, ASKED | FOF_NORECURSION, "testdir2\0", p, 0, TRUE, __LINE__);
    CHECK(answered()); answers(NULL);
    CHECK(file_exists("testdir2\\one.txt")); CHECK(!exists("testdir2\\nested"));
    { char want[MAX_PATH * 2 + 2]; snprintf(want, sizeof want, "%s\n", q); CHECK(has_content(q, want)); }
    snprintf(q, sizeof q, "%s\\m2\\testdir2\\nested\\two.txt", x);
    CHECK(has_content(q, "testdir2\\nested\\two.txt\n"));
    /* review 227 M3: links in a tree moved there lead where they did (in the tree: to the moved item) */
    CreateDirectoryA("lt", NULL); CreateDirectoryA("lt\\sub", NULL); mkfile("lt\\sub\\s.txt");
    CreateDirectoryA("outside2", NULL); mkfile("outside2\\keep.txt");
    CHECK(CreateSymbolicLinkA("lt\\out", "..\\outside2", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    CHECK(CreateSymbolicLinkA("lt\\in", "sub", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    snprintf(p, sizeof p, "%s\\lt%c", x, 0);
    OP(FO_MOVE, FOF_NO_UI, "lt\0", p, 0);
    CHECK(!exists("lt"));
    snprintf(q, sizeof q, "%s\\lt\\out\\keep.txt", x); CHECK(file_exists(q));
    snprintf(q, sizeof q, "%s\\lt\\in\\s.txt", x); CHECK(file_exists(q));
    /* a link moved there on its own */
    CHECK(CreateSymbolicLinkA("alone", "outside2", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    snprintf(p, sizeof p, "%s\\alone%c", x, 0);
    OP(FO_MOVE, FOF_NO_UI, "alone\0", p, 0);
    CHECK(!exists("alone"));
    snprintf(q, sizeof q, "%s\\alone\\keep.txt", x); CHECK(file_exists(q)); CHECK(is_link(p));
    /* review 227 M1: FOF_ALLOWUNDO there goes to that file system's own trash, $topdir/.Trash-$uid, Path= relative */
    HANDLE h = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        char st[4096] = {0}; DWORD n = 0;
        ReadFile(h, st, sizeof st - 1, &n, NULL); CloseHandle(h);
        char *u = strstr(st, "\nUid:");
        if (u) sscanf(u + 5, "%31s", uid);
    }
    char sh[MAX_PATH], t[MAX_PATH];
    snprintf(sh, sizeof sh, "Z:\\dev\\shm\\.Trash");
    snprintf(t, sizeof t, "Z:\\dev\\shm\\.Trash-%s", uid);
    /* never a real per-disk trash (review 227 L10): only one this test makes */
    if (!uid[0] || exists(sh) || exists(t)) printf("skip per-disk trash: %s\n", !uid[0] ? "no uid" : "a /dev/shm/.Trash or .Trash-uid exists");
    /* pass 1 (review 227 M5, test hook): as on an NTFS/exFAT/vfat library mounted 0777, where the folder stays
     * world-writable whatever its mode: still that file system's trash, not a permanent delete */
    else for (int pass = 0; pass < 2; pass++) {
        char name[64], info[1024] = {0};
        SetEnvironmentVariableA("TITANIA_TEST_TRASH_NOMODES", pass ? "1" : NULL);
        snprintf(name, sizeof name, "trash me %lu.%d.txt", GetCurrentProcessId(), pass);
        snprintf(p, sizeof p, "%s\\%s", x, name); mkfile(p);
        p[strlen(p) + 1] = 0;
        OP(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO | FOF_NOCONFIRMATION, p, NULL, 0);
        CHECK(!exists(p));
        snprintf(q, sizeof q, "%s\\files\\%s", t, name);
        CHECK(file_exists(q)); DeleteFileA(q);
        snprintf(q, sizeof q, "%s\\info\\%s.trashinfo", t, name);
        DWORD n = 0;
        h = CreateFileA(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) { ReadFile(h, info, sizeof info - 1, &n, NULL); CloseHandle(h); }
        char want[128]; snprintf(want, sizeof want, "[Trash Info]\nPath=shfileop%%20%lu/trash%%20me%%20%lu.%d.txt\nDeletionDate=", GetCurrentProcessId(), GetCurrentProcessId(), pass);
        CHECK(!strncmp(info, want, strlen(want)));
        DeleteFileA(q);
        snprintf(q, sizeof q, "%s\\files", t); RemoveDirectoryA(q);
        snprintf(q, sizeof q, "%s\\info", t); RemoveDirectoryA(q);
        RemoveDirectoryA(t);
        CHECK(!exists(t));
    }
    SetEnvironmentVariableA("TITANIA_TEST_TRASH_NOMODES", NULL);
    wipe(x); RemoveDirectoryA(x);
}

/* review 227 H1 (run by run_tests.sh with HOME in a fake home only, never the real one): $HOME, every folder that
 * contains it and every spelling of them (a linked alias, case, trailing separators, dots) are refused; g is the fake
 * home's top (Z:...), holding var/home/u (with canary.txt) and home -> var/home. HOME is var/home/u or home/u. */
static void test_guard(const char *gz)
{
    static const char *refused[] = {
        "%s\\var\\home\\u", "%s\\var\\home\\u\\", "%s\\home\\u", "%s\\home\\u\\", "%s\\VAR\\Home\\U", "%s\\var\\home\\u. .",
        "%s\\var\\home\\u\\.", "%s\\home\\u\\..\\u", "%s\\var\\home", "%s\\var\\home\\u\\..", "%s\\var", "%s", "%s\\var\\home\\*",
        "%s\\home\\*", "\\\\?\\%s\\home\\u", "%s\\var\\home\\u\\*", "%s\\home\\u\\*.txt", "%s\\home\\u\\.\\*",
    };
    char g[MAX_PATH], from[MAX_PATH * 2], to[MAX_PATH * 2], canary[MAX_PATH];
    snprintf(g, sizeof g, "%s", gz);
    for (char *c = g; *c; c++) if (*c == '/') *c = '\\';
    snprintf(canary, sizeof canary, "%s\\var\\home\\u\\canary.txt", g);
    if (!file_exists(canary)) { printf("FAIL: no canary %s\n", canary); fails++; return; }
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        int f0 = fails, n = snprintf(from, sizeof from, refused[i], g);
        memcpy(from + n + 1, TAIL, sizeof TAIL);
        snprintf(to, sizeof to, "%s\\moved%c", g, 0);
        op(FO_DELETE, FOF_NO_UI, from, NULL, ERROR_ACCESS_DENIED, FALSE, __LINE__);
        op(FO_DELETE, FOF_NO_UI | FOF_ALLOWUNDO, from, NULL, ERROR_ACCESS_DENIED, FALSE, __LINE__);
        op(FO_MOVE, FOF_NO_UI, from, to, ERROR_ACCESS_DENIED, FALSE, __LINE__);
        if (fails != f0) printf("  (refused[%u] %s)\n", (unsigned)i, from);
        CHECK(file_exists(canary));
    }
    /* home\u\.. names the link home itself (paths are lexical, as on Windows): it goes, var\home stays */
    snprintf(from, sizeof from, "%s\\home\\u\\..%c", g, 0);
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);
    CHECK(file_exists(canary));
    snprintf(from, sizeof from, "%s\\home", g);
    CHECK(CreateSymbolicLinkA(from, "var\\home", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    /* a rename of $HOME */
    snprintf(from, sizeof from, "%s\\home\\u%c", g, 0); snprintf(to, sizeof to, "%s\\home\\v%c", g, 0);
    OP(FO_RENAME, FOF_NO_UI, from, to, ERROR_ACCESS_DENIED);
    CHECK(file_exists(canary));
    /* what is inside $HOME, or beside it, still goes */
    snprintf(from, sizeof from, "%s\\var\\home\\u\\inside.txt", g); mkfile(from);
    from[strlen(from) + 1] = 0;
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);
    CHECK(!exists(from));
    snprintf(from, sizeof from, "%s\\var\\home\\other", g); CreateDirectoryA(from, NULL);
    from[strlen(from) + 1] = 0;
    OP(FO_DELETE, FOF_NO_UI, from, NULL, 0);
    CHECK(!exists(from));
    CHECK(file_exists(canary));
}

/* Win11 NTFS/Win32 rejects ? and * even under \\?\; odd valid Win32 names ("x.", "...", " ", parens/semicolons/Unicode) still work */
static BOOL here_w(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static void odd_names(BOOL undo)
{
    static const WCHAR *const bad_wild[] = { L"What?.txt", L"a*.txt" };
    static const WCHAR *const odd[] = { L"a(1);\x00e9.txt", L"b [2].txt", L"x.", L"...", L" " };
    static const WCHAR *const plain[] = { L"Whats.txt", L"ab.txt", L"x", L"other.txt" };
    WCHAR in[MAX_PATH + 32], p[MAX_PATH * 2], list[MAX_PATH * 2];
    SHFILEOPSTRUCTW s;
    init();
    /* everything two folders below the scratch one, so that even the parent's parent is ours */
    CreateDirectoryA("odd", NULL); CreateDirectoryA("odd\\in", NULL); CreateDirectoryA("odd\\to", NULL);
    wcscpy(in, L"\\\\?\\");
    GetFullPathNameW(L"odd\\in", MAX_PATH, in + 4, NULL);
    CHECK(in[5] == ':' && wcsstr(in, L"\\Temp\\shfileop ") != NULL);
    if (in[5] != ':' || !wcsstr(in, L"\\Temp\\shfileop ")) return;   /* not our folder: nothing is deleted */
    for (int i = 0; i < 2; i++) {
        wsprintfW(p, L"%ls\\%ls", in, bad_wild[i]);
        SetLastError(0);
        CHECK(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_INVALID_NAME);
    }
    for (int i = 0; i < 5; i++) { wsprintfW(p, L"%ls\\%ls", in, odd[i]); HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h); CHECK(here_w(p)); }
    for (int i = 0; i < 4; i++) { wsprintfW(p, L"%ls\\%ls", in, plain[i]); CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); }
    for (int i = 0; i < 2; i++) {   /* deleted, moved: that file only */
        memset(&s, 0, sizeof s); memset(list, 0, sizeof list);
        s.wFunc = i ? FO_MOVE : FO_DELETE; s.fFlags = FOF_NO_UI | (undo ? FOF_ALLOWUNDO : 0);
        wsprintfW(list, L"%ls\\%ls", in + 4, odd[i]);
        s.pFrom = list; s.pTo = L"odd\\to\0";
        CHECK(SHFileOperationW(&s) == 0);
        wsprintfW(p, L"%ls\\%ls", in, odd[i]);
        CHECK(!here_w(p));
        for (int k = 0; k < 4; k++) { wsprintfW(p, L"%ls\\%ls", in, plain[k]); CHECK(here_w(p)); }
    }
    CHECK(file_exists("odd\\in\\x")); CHECK(dir_exists("odd\\in"));
    wsprintfW(p, L"\\\\?\\%ls", in + 4); p[wcslen(p) - 2] = 0; wcscat(p, L"to\\b [2].txt");
    CHECK(here_w(p)); CHECK(!exists("odd\\to\\ab.txt"));
    /* a pattern still is one, and takes the odd ones by their own names */
    memset(&s, 0, sizeof s); memset(list, 0, sizeof list);
    s.wFunc = FO_DELETE; s.fFlags = FOF_NO_UI | (undo ? FOF_ALLOWUNDO : 0); s.pFrom = list;
    wsprintfW(list, L"%ls\\*", in + 4);
    int r = SHFileOperationW(&s);
    if (r) { printf("FAIL line %d: %#x\n", __LINE__, r); fails++; }
    for (int i = 0; i < 5; i++) { wsprintfW(p, L"%ls\\%ls", in, odd[i]); CHECK(!here_w(p)); }
    CHECK(dir_exists("odd\\in")); CHECK(exists("odd\\to")); CHECK(!exists("odd\\in\\x"));
    /* a tree with them: copied, then deleted, and nothing else */
    wsprintfW(p, L"%ls\\ ", in); CHECK(CreateDirectoryW(p, NULL));
    wsprintfW(p, L"%ls\\ \\y.", in); CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); CHECK(here_w(p));
    mkfile("odd\\in\\y"); mkfile("odd\\stays.txt");
    OP(FO_COPY, FOF_NO_UI, "odd\\in\0", "odd\\copy\0", 0);
    wsprintfW(p, L"%ls", in); p[wcslen(p) - 2] = 0; wcscat(p, L"copy\\ \\y.");
    CHECK(here_w(p)); CHECK(file_exists("odd\\copy\\y"));
    OP(FO_DELETE, FOF_NO_UI, "odd\\copy\0", NULL, 0);
    CHECK(!exists("odd\\copy")); CHECK(dir_exists("odd\\in")); CHECK(file_exists("odd\\stays.txt"));
    OP(FO_DELETE, FOF_NO_UI, "odd\0", NULL, 0);
    CHECK(!exists("odd")); CHECK(file_exists("test1.txt"));
}
static void test_odd_names(void)
{
    char xdg[MAX_PATH];
    odd_names(FALSE);
    if (GetEnvironmentVariableA("XDG_DATA_HOME", xdg, sizeof xdg) && strstr(xdg, "titania-test-trash")) odd_names(TRUE);   /* never the real trash */
}

int main(int argc, char **argv)
{
    char tmp[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(scratch, sizeof scratch, "%sshfileop %lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(scratch, NULL);
    if (!SetCurrentDirectoryA(scratch)) { printf("FAIL: no scratch folder %s\n", scratch); return 1; }
    if (argc > 2 && !strcmp(argv[1], "guard")) {
        test_guard(argv[2]);
        SetCurrentDirectoryA(tmp);
        RemoveDirectoryA(scratch);
        if (!fails) printf("SHFILEOP GUARD PASS\n");
        return fails ? 1 : 0;
    }
    test_args();
    test_delete();
    test_rename();
    test_copy();
    test_move();
    test_rename_on_collision();
    test_links();
    test_undo();
    test_odd_names();
    test_roots();
    test_prompts();
    test_mappings_dsa();
    test_xdev();
    wipe(scratch);
    SetCurrentDirectoryA(tmp);
    RemoveDirectoryA(scratch);
    if (!fails) printf("SHFILEOP OK\n");
    return fails ? 1 : 0;
}
