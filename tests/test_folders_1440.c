/*
 * FindFirstFile, attributes by handle, DeleteFile, CopyFile, CopyFile2, ReplaceFile and MoveFile (batch FOLDERS). Started by folders.sh: PART FOLDER [OTHER_VOLUME].
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
static const char *D, *O;

static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", dir, leaf);
    return r;
}
static const char *at(const char *leaf) { return in(D, leaf); }
static void put(const char *p, const char *text)
{
    DWORD n; HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "%s: %lu", p, GLE);
    CloseHandle(f);
}
/* the first 63 characters, "(none)" for no file */
static const char *text(const char *p)
{
    static char b[4][64]; static int i;
    char *r = b[i++ & 3]; DWORD n = 0;
    HANDLE f = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return "(none)";
    ReadFile(f, r, 63, &n, NULL); r[n] = 0;
    CloseHandle(f);
    return r;
}
#define HOLDS(p, t) CHECK(!strcmp(text(p), t), "%s has \"%.20s\"", p, text(p))
/* the names of the folder in the order FindNextFile gives them */
static const char *list(const char *dir, const char *mask)
{
    static char r[4096]; WIN32_FIND_DATAA fd; size_t n = 0;
    r[0] = 0;
    HANDLE h = FindFirstFileA(in(dir, mask), &fd);
    if (h == INVALID_HANDLE_VALUE) return r;
    do if (strcmp(fd.cFileName, ".") && strcmp(fd.cFileName, "..")) n += (size_t)snprintf(r + n, sizeof r - n, " %s", fd.cFileName); while (n < sizeof r && FindNextFileA(h, &fd));
    CHECK(GetLastError() == ERROR_NO_MORE_FILES, "%lu", GLE);
    FindClose(h);
    return r;
}
static void empty(const char *dir)
{
    WIN32_FIND_DATAA fd; HANDLE h = FindFirstFileA(in(dir, "*"), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { SetFileAttributesA(in(dir, fd.cFileName), FILE_ATTRIBUTE_NORMAL); DeleteFileA(in(dir, fd.cFileName)); } while (FindNextFileA(h, &fd));
    FindClose(h);
    CHECK(!*list(dir, "*"), "left:%s", list(dir, "*"));
}

/* ---- RH-3, PERF-16: order and masks; FN-1: one handle in two threads */
static HANDLE fn_h; static volatile LONG fn_seen[3000], fn_go;
static DWORD WINAPI next_files(void *p)
{
    WIN32_FIND_DATAA fd; int i;
    (void)p;
    while (!fn_go) Sleep(0);
    while (FindNextFileA(fn_h, &fd)) if (sscanf(fd.cFileName, "f%d", &i) == 1) InterlockedIncrement(&fn_seen[i]);
    return GetLastError();
}
static void find(void)
{
    static const char *const names[] = { "there", "old", "_x", "Zed", "alpha.TXT", "Beta.txt", "page.html", "a.b.c", "longer name.text", "\xe4", "10", "9" };
    static const struct { const char *mask, *want; } T[] = {
        { "*", " 10 9 a.b.c alpha.TXT Beta.txt longer name.text old page.html there Zed _x \xe4" },
        { "*.*", " 10 9 a.b.c alpha.TXT Beta.txt longer name.text old page.html there Zed _x \xe4" },
        { "*.txt", " alpha.TXT Beta.txt" }, { "*.htm", " page.html" }, { "*.TEX", " longer name.text" }, { "*.html", " page.html" }, { "*.c", " a.b.c" },
        { "*.b.c", " a.b.c" }, { "LONGER~1.*", " longer name.text" }, { "?e*", " Beta.txt Zed" }, { "*.", " 10 9 old there Zed _x \xe4" }, { "*d", " old Zed" }, { "nothing*", "" },
    };
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) put(at(names[i]), "x");
    for (unsigned i = 0; i < sizeof T / sizeof *T; i++) { const char *l = list(D, T[i].mask); CHECK(!strcmp(l, T[i].want), "%s:%s", T[i].mask, l); }
    empty(D);
}
static void threads(void)
{
    char n[16]; WIN32_FIND_DATAA fd; HANDLE t[2]; DWORD rc;
    for (int i = 0; i < 3000; i++) { snprintf(n, sizeof n, "f%d", i); CloseHandle(CreateFileA(at(n), GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL)); }
    fn_h = FindFirstFileA(at("*"), &fd);
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, next_files, NULL, 0, NULL);
    fn_go = 1;
    for (int i = 0; i < 2; i++) { WaitForSingleObject(t[i], INFINITE); GetExitCodeThread(t[i], &rc); CHECK(rc == ERROR_NO_MORE_FILES, "%lu", (unsigned long)rc); CloseHandle(t[i]); }
    FindClose(fn_h);
    int wrong = 0;
    for (int i = 0; i < 3000; i++) wrong += fn_seen[i] != 1;
    CHECK(!wrong, "%d of 3000 names not told exactly once", wrong);
}

/* ---- KL-20: attributes by handle are the file's, not those of the neighbour its name means */
static void handle_attrs(void)
{
    FILE_BASIC_INFO bi = { .FileAttributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN }, got;
    char dot[MAX_PATH]; snprintf(dot, sizeof dot, "\\\\?\\%s", at("foo."));
    put(at("foo"), "neighbour"); put(dot, "dot");
    HANDLE f = CreateFileA(dot, GENERIC_READ | FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && SetFileInformationByHandle(f, FileBasicInfo, &bi, sizeof bi), "%lu", GLE);
    CHECK(GetFileInformationByHandleEx(f, FileBasicInfo, &got, sizeof got) && (got.FileAttributes & 3) == 3, "%lx", (unsigned long)got.FileAttributes);
    CHECK(!(GetFileAttributesA(at("foo")) & 3), "the neighbour: %lx", (unsigned long)GetFileAttributesA(at("foo")));
    bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    CHECK(SetFileInformationByHandle(f, FileBasicInfo, &bi, sizeof bi) && !(GetFileAttributesA(dot) & 3), "%lu", GLE);
    CloseHandle(f);
    DeleteFileA(dot); empty(D);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) return 2;
    D = argv[2]; O = argc > 3 ? argv[3] : NULL;
    if (!strcmp(argv[1], "find")) find();
    else if (!strcmp(argv[1], "threads")) threads();
    else if (!strcmp(argv[1], "attrs")) handle_attrs();
    else return 2;
    if (g_fail) { printf("%s: %d failed\n", argv[1], g_fail); return 1; }
    printf("part %s ok\n", argv[1]);
    return 0;
}
