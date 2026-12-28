/*
 * test_ansi_paths_1440: names outside ASCII through the functions of the A family. A program gets and gives them in its ANSI
 * code page (file functions: the OEM code page after SetFileApisToOEM), never in UTF-8, and a length counts bytes.
 *  - SearchPathA, OpenFile, LZOpenFile, GetExpandedName (DUP-1), Process32First, Module32First, LdrQueryProcessModuleInformation
 *    (DUP-2), and the same mistake in msdelta, pdh, gdiplus, avicap32, cfgmgr32, jsproxy, npptools, rpcrt4, regapi, wdscore,
 *    inetcomm, atmlib, inseng and odbcbcp
 *  - LZOpenFile turns to the packed name only when the plain one is not there, and never to make it (DUP-10, ANSI3-3; run17 sweep215 lzopen)
 *  - OpenFile, LZOpenFile and GetExpandedName with a folder or name outside the ANSI code page: never the file its best fit names
 *  - device names: the answers of Windows 11 26100 for links, moves, folders, deletes (run4 sweep116 devnames, run6 sweep119
 *    devfile, run17 sweep215 devname: the whole table, run18 sweep222), and no file of that name (DUP-13)
 *  - ReplaceFile: a backup that is one of the two files, however it is written or reached, a replacement on another volume or a step that is
 *    refused loses nothing (TT_TEST_CLOSED: a folder "closed" the test may not write, with a file "old", and room for others beside it)
 * run_tests.sh runs it under the ANSI code pages 1252, 932, 936 and UTF-8 (TITANIA_LOCALE, TITANIA_ACP), as a user whose name
 * is not ASCII either.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <lzexpand.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <rpc.h>
#include <shlobj.h>
#include <tlhelp32.h>

static int fails;
static void wipe(const WCHAR *folder);
#define CHECK(c, fmt, ...) do { if (!(c)) { printf("FAIL line %d: " fmt " [%s]\n", __LINE__, ##__VA_ARGS__, #c); fails++; } } while (0)
#define PROC(ret, name, args) ret (WINAPI *p##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(m, #name); \
    CHECK(p##name != NULL, #name " missing")

static const WCHAR *name;       /* a name with characters outside ASCII, all in the ANSI code page */
static WCHAR dir[MAX_PATH];     /* a folder of that name, with a backslash at the end */

static UINT file_cp(void) { return AreFileApisANSI() ? CP_ACP : CP_OEMCP; }
/* w as the program sees it; four results live at a time */
static const char *cv(UINT cp, const WCHAR *w)
{
    static char buf[4][1024];
    static int i;
    char *b = buf[i++ & 3];
    int n = WideCharToMultiByte(cp, 0, w, -1, b, sizeof buf[0], NULL, NULL);
    CHECK(n > 0, "WideCharToMultiByte");
    return b;
}
#define A(w) cv(CP_ACP, w)
#define F(w) cv(file_cp(), w)
static const WCHAR *in_dir(const WCHAR *file)
{
    static WCHAR buf[4][MAX_PATH];
    static int i;
    WCHAR *b = buf[i++ & 3];
    swprintf(b, MAX_PATH, L"%ls%ls", dir, file);
    return b;
}
/* for messages: bytes, whatever the code page */
static const char *hex(const char *s)
{
    static char buf[4][400];
    static int i;
    char *b = buf[i++ & 3], *p = b;
    for (*p = 0; s && *s && p < b + 390; s++) p += sprintf(p, (BYTE)*s < 0x80 && *s != '<' ? "%c" : "<%02X>", (BYTE)*s);
    return b;
}
static void put(const WCHAR *path, const void *data, DWORD n)
{
    DWORD wr = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &wr, NULL) && wr == n, "create %s: %lu", hex(cv(CP_UTF8, path)), GetLastError());
    CloseHandle(h);
}
static BOOL there(const WCHAR *path) { return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES; }
static int same_file(HANDLE h, const WCHAR *path)
{
    BY_HANDLE_FILE_INFORMATION a, b;
    HANDLE o = CreateFileW(path, 0, 7, NULL, OPEN_EXISTING, 0, NULL);
    int r = GetFileInformationByHandle(h, &a) && GetFileInformationByHandle(o, &b) &&
            a.nFileIndexLow == b.nFileIndexLow && a.nFileIndexHigh == b.nFileIndexHigh;
    CloseHandle(o);
    return r;
}

static int holds(const WCHAR *path, const char *text)
{
    char b[16] = "";
    DWORD n = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    int r = h != INVALID_HANDLE_VALUE && ReadFile(h, b, sizeof b - 1, &n, NULL) && !strcmp(b, text);
    CloseHandle(h);
    return r;
}

/* ---- DUP-1: SearchPathA, OpenFile, LZOpenFile, GetExpandedName; twice, with the ANSI and with the OEM code page */
static void t_search_path(void)
{
    WCHAR file[64], want[MAX_PATH];
    swprintf(file, 64, L"%ls.dat", name);
    wcscpy(want, in_dir(file));
    const char *a = F(want), *fa = F(file), *da = F(dir);
    DWORD len = (DWORD)strlen(a);
    char buf[600], *part = NULL;

    SetLastError(77);
    DWORD r = SearchPathA(da, fa, NULL, sizeof buf, buf, &part);
    CHECK(r == len && !strcmp(buf, a), "SearchPathA %lu of %lu: %s, not %s (error %lu)", r, len, hex(buf), hex(a), GetLastError());
    CHECK(r && part == buf + strlen(da) && !strcmp(part, fa), "the file part at %d, not %d", part ? (int)(part - buf) : -1, (int)strlen(da));
    r = SearchPathA(da, F(name), ".dat", sizeof buf, buf, NULL);
    CHECK(r == len && !strcmp(buf, a), "with an extension %lu: %s", r, hex(buf));
    r = SearchPathA(da, fa, NULL, 0, NULL, NULL);
    CHECK(r == len + 1, "size asked for: %lu, not %lu", r, len + 1);
    memset(buf, '#', sizeof buf);
    r = SearchPathA(da, fa, NULL, len, buf, NULL);       /* the 0 at the end has no room */
    CHECK(r == len + 1 && buf[0] == '#' && buf[len] == '#', "one byte short: %lu, not %lu, buffer %02X", r, len + 1, (BYTE)buf[0]);
    memset(buf, '#', sizeof buf);
    r = SearchPathA(da, fa, NULL, len + 1, buf, NULL);
    CHECK(r == len && !strcmp(buf, a) && buf[len + 1] == '#', "exactly enough: %lu, not %lu", r, len);
}
static void t_open_file(void)
{
    WCHAR file[64], want[MAX_PATH];
    OFSTRUCT of;
    swprintf(file, 64, L"%ls.dat", name);
    wcscpy(want, in_dir(file));
    const char *a = F(want);
    HFILE f = OpenFile(a, &of, OF_READ);
    CHECK(f != HFILE_ERROR && of.nErrCode == 0, "OpenFile: error %u", of.nErrCode);
    CHECK(f != HFILE_ERROR && same_file((HANDLE)(LONG_PTR)f, want), "another file");
    CHECK(!strcmp((char *)of.szPathName, a), "szPathName %s, not %s", hex((char *)of.szPathName), hex(a));
    if (f != HFILE_ERROR) CloseHandle((HANDLE)(LONG_PTR)f);
    CHECK(OpenFile(a, &of, OF_EXIST) == 1, "OF_EXIST: error %u", of.nErrCode);
    CHECK(OpenFile(NULL, &of, OF_EXIST | OF_REOPEN) == 1, "OF_REOPEN: error %u", of.nErrCode);
    /* by its name alone, from the current folder */
    SetCurrentDirectoryW(dir);
    CHECK(OpenFile(F(file), &of, OF_EXIST) == 1 && !strcmp((char *)of.szPathName, a), "from the current folder: error %u, %s", of.nErrCode, hex((char *)of.szPathName));
    SetCurrentDirectoryW(L"C:\\");
    const WCHAR *gone = in_dir(L"gone.dat");
    put(gone, "x", 1);
    CHECK(OpenFile(F(gone), &of, OF_DELETE) == 1 && !there(gone), "OF_DELETE: error %u", of.nErrCode);
}
static void t_lz(void)
{
    /* a packed file: "SZDD", method 'A', last character '1', size 1; one flag byte and the literal 'z' */
    static const BYTE packed[] = { 'S','Z','D','D',0x88,0xF0,0x27,0x33,'A','1', 1,0,0,0, 1,'z' };
    OFSTRUCT of;
    char out[MAX_PATH], b[2] = "";
    WCHAR outw[MAX_PATH], file[64];
    put(in_dir(L"p.tx_"), packed, sizeof packed);
    INT h = LZOpenFileA((LPSTR)F(in_dir(L"p.tx1")), &of, OF_READ);
    CHECK(h >= 0 && LZRead(h, b, 1) == 1 && b[0] == 'z', "LZOpenFileA of the packed file: %d, error %u", h, of.nErrCode);
    CHECK(!strcmp((char *)of.szPathName, F(in_dir(L"p.tx_"))), "szPathName %s", hex((char *)of.szPathName));
    if (h >= 0) LZClose(h);
    h = LZOpenFileW((LPWSTR)in_dir(L"p.tx1"), &of, OF_READ);
    CHECK(h >= 0, "LZOpenFileW: %d, error %u", h, of.nErrCode);
    if (h >= 0) LZClose(h);
    /* the extension is one character, whatever its bytes: "a.<c>" is packed as "a.<c>_" */
    swprintf(file, 64, L"a.%lc_", name[0]);
    put(in_dir(file), packed, sizeof packed);
    file[3] = 0;
    h = LZOpenFileA((LPSTR)F(in_dir(file)), &of, OF_READ);
    CHECK(h >= 0, "LZOpenFileA of %s: %d, error %u", hex(F(file)), h, of.nErrCode);
    if (h >= 0) LZClose(h);
    CHECK(GetExpandedNameA((LPSTR)F(in_dir(L"p.tx_")), out) == 1 && !strcmp(out, F(in_dir(L"p.tx1"))), "GetExpandedNameA: %s", hex(out));
    outw[0] = 0;
    GetExpandedNameW((LPWSTR)in_dir(L"p.tx_"), outw);
    CHECK(!wcscmp(outw, in_dir(L"p.tx1")), "GetExpandedNameW: %s", hex(A(outw)));
    /* a last character whose second byte is '_' is not a '_': the name stays */
    if (GetACP() == 932) {
        const WCHAR *w = in_dir(L"q.ab\u30C0");
        put(w, packed, sizeof packed);
        CHECK(GetExpandedNameA((LPSTR)F(w), out) == 1 && !strcmp(out, F(w)), "GetExpandedNameA: %s, not %s", hex(out), hex(F(w)));
    }
}

/* ---- DUP-10, ANSI3-3: the packed name only when the plain one is not found, whatever for, but never to make it */
static void t_lz_modes(void)
{
    OFSTRUCT of;
    static const WCHAR t[] = L"C:\\lzt.dat", t_[] = L"C:\\lzt.da_", x[] = L"C:\\lzx.txt", x_[] = L"C:\\lzx.tx_";
    char p[] = "C:\\lzt.dat";
    put(t, "old", 3);
    DeleteFileW(t_); DeleteFileW(x);
    HANDLE held = CreateFileW(t, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    INT h = LZOpenFileA(p, &of, OF_CREATE);
    CHECK(h < 0 && of.nErrCode == ERROR_SHARING_VIOLATION, "OF_CREATE of a file in use: %d, error %u, %s", h, of.nErrCode, (char *)of.szPathName);
    CHECK(!there(t_), "OF_CREATE made lzt.da_");
    if (h >= 0) CloseHandle((HANDLE)(LONG_PTR)h);
    CloseHandle(held);
    put(x_, "packed", 6);
    strcpy(p, "C:\\lzx.txt");
    h = LZOpenFileA(p, &of, OF_DELETE);
    CHECK(h == 0 && of.nErrCode == 0 && !strcmp((char *)of.szPathName, "C:\\lzx.tx_"), "OF_DELETE of a file that is there packed: %d, error %u", h, of.nErrCode);
    CHECK(!there(x_), "OF_DELETE left the packed file lzx.tx_");
    put(x_, "packed", 6);
    h = LZOpenFileA(p, &of, OF_EXIST);
    CHECK(h == 0 && !strcmp((char *)of.szPathName, "C:\\lzx.tx_"), "OF_EXIST still finds the packed file: %d", h);
    /* to write: the packed file while the plain one is missing (i < 2), never while that is in use */
    for (int i = 0; i < 4; i++) {
        if (i == 2) { put(x, "plain", 5); held = CreateFileW(x, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); }
        h = LZOpenFileA(p, &of, i & 1 ? OF_READWRITE : OF_WRITE);
        CHECK(i < 2 ? h >= 0 && of.nErrCode == 0 && !strcmp((char *)of.szPathName, "C:\\lzx.tx_") : h < 0 && of.nErrCode == ERROR_SHARING_VIOLATION,
              "to write, case %d: %d, error %u, %s", i, h, of.nErrCode, (char *)of.szPathName);
        if (h >= 0) { CHECK(_lwrite(h, i ? "pa" : "XX", 2) == 2, "write, case %d: %lu", i, GetLastError()); _lclose(h); }
        CHECK(holds(x_, i ? "packed" : "XXcked"), "case %d: the packed file", i);
    }
    CloseHandle(held);
    DeleteFileW(x);
    DeleteFileW(t); DeleteFileW(t_); DeleteFileW(x_);
}

/* all of run17 sweep215 lzopen.LZOpenFileA: which of the two files are there, and each mode */
static void t_lz_table(void)
{
    static const WCHAR x[] = L"C:\\lzx.txt", x_[] = L"C:\\lzx.tx_";
    static const UINT modes[] = { OF_READ, OF_WRITE, OF_READWRITE, OF_CREATE, OF_DELETE, OF_EXIST };
    static const struct { const char *what; BOOL plain, held, packed; } t[] = { { "only the packed one", 0, 0, 1 }, { "in use", 1, 1, 0 },
        { "in use, both", 1, 1, 1 }, { "both", 1, 0, 1 }, { "none", 0, 0, 0 } };
    for (int i = 0; i < 30; i++) {
        const UINT m = modes[i % 6];
        const BOOL plain = t[i / 6].plain, held = t[i / 6].held, packed = t[i / 6].packed;
        const DWORD err = held && m != OF_EXIST ? ERROR_SHARING_VIOLATION : !plain && !packed && m != OF_CREATE ? ERROR_FILE_NOT_FOUND : 0;
        const DWORD code = m == OF_CREATE && plain && !held ? ERROR_ALREADY_EXISTS : err;
        const WCHAR *path = plain || m == OF_CREATE ? x : x_;
        HANDLE k = NULL;
        OFSTRUCT of;
        memset(&of, 0x55, sizeof of);
        if (plain) put(x, "PLAIN", 5);
        if (packed) put(x_, "PACKED", 6);
        if (held) k = CreateFileW(x, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(77);
        int h = LZOpenFileA("C:\\lzx.txt", &of, m);
        DWORD e = GetLastError();
        CHECK(err ? h == -1 : m == OF_DELETE || m == OF_EXIST ? h == 0 : h >= 0, "%s, mode %x: %d", t[i / 6].what, m, h);
        CHECK(e == code && of.nErrCode == code && of.cBytes == (err ? 0x55 : sizeof of), "%s, mode %x: error %lu, nErrCode %u, not %lu; cBytes %u", t[i / 6].what, m, e, of.nErrCode, code, of.cBytes);
        CHECK(!strcmp((char *)of.szPathName, A(path)), "%s, mode %x: szPathName %.40s", t[i / 6].what, m, (char *)of.szPathName);
        CHECK(h <= 0 || same_file((HANDLE)(LONG_PTR)h, path), "%s, mode %x: another file", t[i / 6].what, m);
        if (h > 0) LZClose(h);
        if (k) CloseHandle(k);
        const BOOL gone = m == OF_DELETE && !err, made = m == OF_CREATE && !err;
        CHECK(made || (plain && !gone) ? holds(x, made ? "" : "PLAIN") : !there(x), "%s, mode %x: lzx.txt afterwards", t[i / 6].what, m);
        CHECK(packed && !(gone && !plain) ? holds(x_, "PACKED") : !there(x_), "%s, mode %x: lzx.tx_ afterwards", t[i / 6].what, m);
        DeleteFileW(x); DeleteFileW(x_);
    }
    /* OF_PARSE only names x.txt, and the last error is 0 (run18 sweep222 lzopenw.*.OF_PARSE) */
    for (int i = 0; i < 3; i++) {
        OFSTRUCT of;
        memset(&of, 0x55, sizeof of);
        SetLastError(77);
        int h = i == 0 ? OpenFile("C:\\lzx.txt", &of, OF_PARSE) : i == 1 ? LZOpenFileA("C:\\lzx.txt", &of, OF_PARSE) : LZOpenFileW((WCHAR *)x, &of, OF_PARSE);
        CHECK(h == 0 && GetLastError() == 0 && of.nErrCode == 0 && of.cBytes == sizeof of && !strcmp((char *)of.szPathName, A(x)), "OF_PARSE, %d: %d, error %lu", i, h, GetLastError());
    }
}

/* ---- DUP-13: a device's name never becomes a file */
static int listed(const WCHAR *folder, const WCHAR *file)
{
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH];
    int hit = 0;
    swprintf(pat, MAX_PATH, L"%ls*", folder);
    HANDLE h = FindFirstFileW(pat, &fd);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFile");
    do hit |= !_wcsicmp(fd.cFileName, file); while (FindNextFileW(h, &fd));
    FindClose(h);
    return hit;
}
enum { LINK, SYMLINK, SHMKDIR, BACKUP, DEL, RMDIR, FROM, ONTO, MKDIR, ATTRS, QUERY, DELAY_ONTO, DELAY_FROM, GONE, NOWHERE };
#define KEPT 77             /* the last error from before */
#define ANY 0xFFFFFFFF      /* not recorded on Windows: no error code is expected */
static void t_devices(void)
{
    static const char *const what[] = { "CreateHardLinkW", "CreateSymbolicLinkW", "SHCreateDirectoryExW", "ReplaceFileW (backup)", "DeleteFileW",
        "RemoveDirectoryW", "MoveFileExW from", "MoveFileExW onto", "CreateDirectoryW", "SetFileAttributesW",
        "GetFileAttributesExW", "MoveFileExW DELAY_UNTIL_REBOOT onto", "MoveFileExW DELAY_UNTIL_REBOOT from D\\NUL onto", "MoveFileExW to NULL from missing",
        "MoveFileExW to NULL from" };
    /* names with a '\' in front: in the folder, where only nul is a device; the others alone, from the current folder */
    static const struct { BYTE call; const WCHAR *n; BOOL ok; DWORD err; BOOL made; } t[] = {
        { LINK, L"\\NUL", 0, 17 }, { LINK, L"nul", 0, 17 }, { LINK, L"con", 0, 87 }, { LINK, L"aux", 0, 2 }, { LINK, L"com1", 0, 2 },
        { LINK, L"lpt1", 0, 2 }, { LINK, L"com7", 0, 2 }, { LINK, L"conin$", 0, 17 }, { LINK, L"\\missing\\nul", 0, 3 },
        { LINK, L"\\nul.txt", 1, KEPT, 1 }, { LINK, L"\\com7", 1, KEPT, 1 }, { LINK, L"\\con", 1, KEPT, 1 }, { LINK, L"com1.txt", 1, KEPT, 1 },
        { SYMLINK, L"\\NUL", 0, 1 }, { SYMLINK, L"com7", 0, 2 }, { SYMLINK, L"\\missing\\b", 0, 3 }, { LINK, L"\\missing\\b", 0, 3 },
        { SHMKDIR, L"com7", 0, ANY },
        { BACKUP, L"\\NUL", 0, 1175 }, { BACKUP, L"com7", 0, 1175 }, { BACKUP, L"\\missing\\b", 0, 1175 },
        { BACKUP, NULL, 0, 1176 },   /* the replaced file itself */
        { DEL, L"\\nul", 0, 87 }, { DEL, L"nul", 0, 87 }, { DEL, L"con", 0, 5 }, { DEL, L"aux", 0, 2 }, { DEL, L"com1", 0, 2 },
        { DEL, L"lpt1", 0, 2 }, { DEL, L"conin$", 0, 5 }, { DEL, L"\\con", 0, 2 }, { DEL, L"nul.txt", 0, 2 },
        { RMDIR, L"\\nul", 0, 87 }, { RMDIR, L"con", 0, 5 }, { FROM, L"\\nul", 0, 87 }, { FROM, L"con", 0, 5 },
        { ONTO, L"\\nul", 0, 183 }, { ONTO, L"nul", 0, 183 }, { ONTO, L"con", 0, 183 }, { ONTO, L"aux", 0, 183 }, { ONTO, L"com1", 0, 183 },
        { ONTO, L"lpt1", 0, 183 }, { ONTO, L"conin$", 0, 183 }, { ONTO, L"\\aux", 1, KEPT, 1 },
        { MKDIR, L"\\nul", 1, KEPT }, { MKDIR, L"nul", 1, KEPT }, { MKDIR, L"conin$", 1, KEPT }, { MKDIR, L"con", 0, 267 }, { MKDIR, L"aux", 0, 267 },
        { MKDIR, L"com1", 0, 267 }, { MKDIR, L"lpt1", 0, 267 }, { MKDIR, L"\\con", 1, KEPT, 1 }, { MKDIR, L"nul.txt", 1, KEPT, 1 },
        { ATTRS, L"\\nul", 0, 1 },
        /* run18 sweep222 win32.*, move.*, crt.*.rename.to.D-missing-nul */
        { ATTRS, L"nul", 0, 1 }, { ATTRS, L"con", 0, 87 }, { ATTRS, L"conin$", 0, 1 }, { ATTRS, L"conout$", 0, 1 }, { ATTRS, L"prn", 0, 2 },
        { ATTRS, L"aux", 0, 2 }, { ATTRS, L"com7", 0, 2 }, { ATTRS, L"\\con", 0, 2 }, { ATTRS, L"\\missing\\nul", 0, 3 },
        { QUERY, L"nul", 0, 87 }, { QUERY, L"\\nul", 0, 87 }, { QUERY, L"con", 0, 87 }, { QUERY, L"conin$", 0, 1 }, { QUERY, L"conout$", 0, 1 },
        { QUERY, L"prn", 0, 2 }, { QUERY, L"aux", 0, 2 }, { QUERY, L"com7", 0, 2 }, { QUERY, L"\\con", 0, 2 }, { QUERY, L"\\missing\\nul", 0, 3 },
        { DEL, L"conout$", 0, 5 }, { DEL, L"prn", 0, 2 }, { DEL, L"com7", 0, 2 }, { DEL, L"\\missing\\nul", 0, 3 },
        { RMDIR, L"conin$", 0, 5 }, { RMDIR, L"conout$", 0, 5 }, { RMDIR, L"prn", 0, 2 }, { RMDIR, L"com7", 0, 2 }, { RMDIR, L"\\missing\\nul", 0, 3 },
        { FROM, L"conin$", 0, 5 }, { FROM, L"conout$", 0, 5 }, { FROM, L"prn", 0, 2 }, { FROM, L"com7", 0, 2 }, { FROM, L"\\missing\\nul", 0, 3 }, { FROM, L"\\missing\\con", 0, 3 }, { FROM, L"\\missing\\nul.txt", 0, 3 },
        { ONTO, L"\\missing\\nul", 0, 183 }, { ONTO, L"com7", 0, 183 }, { ONTO, L"conout$", 0, 183 },
        { DELAY_ONTO, L"\\nul", 0, 183 }, { DELAY_ONTO, L"nul", 0, 183 }, { DELAY_ONTO, L"com7", 0, 183 },
        { DELAY_FROM, L"\\nul", 0, 183 }, { DELAY_FROM, L"nul", 0, 183 }, { DELAY_FROM, L"com7", 0, 183 }, { DELAY_FROM, L"\\new", 0, 87 },
        { GONE, L"\\gone", 0, 2 }, { NOWHERE, L"other", 0, 3, 1 }, { NOWHERE, L"\\nul", 0, 87 },
    };
    WCHAR r[MAX_PATH], s[MAX_PATH], sub[MAX_PATH], other[MAX_PATH], moved[MAX_PATH], d[MAX_PATH], nul[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA fa = { 0 };
    wcscpy(r, in_dir(L"replaced")); wcscpy(s, in_dir(L"replacement"));
    wcscpy(sub, in_dir(L"dev\\")); wcscpy(other, in_dir(L"dev\\other")); wcscpy(moved, in_dir(L"dev\\moved")); wcscpy(nul, in_dir(L"dev\\nul"));
    CHECK(CreateDirectoryW(sub, NULL) && SetCurrentDirectoryW(sub), "a folder: %lu", GetLastError());
    put(r, "old", 3); put(s, "newer", 5);
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        const WCHAR *n = t[i].n ? t[i].n : r, *base = wcsrchr(n, '\\') ? wcsrchr(n, '\\') + 1 : n;
        BOOL ok = FALSE;
        put(other, "x", 1);
        swprintf(d, MAX_PATH, L"%ls%ls", *n == '\\' ? sub : L"", n + (*n == '\\'));
        SetLastError(KEPT);
        switch (t[i].call) {
        case LINK: ok = CreateHardLinkW(d, r, NULL); break;
        case SYMLINK: ok = CreateSymbolicLinkW(d, r, 2); break;
        case SHMKDIR: ok = !SHCreateDirectoryExW(NULL, d, NULL); break;
        case BACKUP: ok = ReplaceFileW(r, s, d, 0, NULL, NULL); break;
        case DEL: ok = DeleteFileW(d); break;
        case RMDIR: ok = RemoveDirectoryW(d); break;
        case FROM: ok = MoveFileExW(d, moved, 0); break;
        case ONTO: ok = MoveFileExW(other, d, MOVEFILE_REPLACE_EXISTING); break;
        case MKDIR: ok = CreateDirectoryW(d, NULL); break;
        case ATTRS: ok = SetFileAttributesW(d, FILE_ATTRIBUTE_HIDDEN); break;
        case QUERY: ok = GetFileAttributesExW(d, GetFileExInfoStandard, &fa); break;
        case DELAY_ONTO: ok = MoveFileExW(other, d, MOVEFILE_DELAY_UNTIL_REBOOT); break;
        case DELAY_FROM: ok = MoveFileExW(nul, d, MOVEFILE_DELAY_UNTIL_REBOOT); break;
        case GONE: case NOWHERE: ok = MoveFileExW(d, NULL, 0); break;
        }
        DWORD e = GetLastError();
        CHECK(!ok == !t[i].ok && (e == t[i].err || (t[i].err == ANY && (e != KEPT || t[i].call == SHMKDIR))), "%s %ls: %d, error %lu, not %d, %lu", what[t[i].call], t[i].n ? n : L"itself", ok, e, t[i].ok, t[i].err);
        CHECK(listed(sub, base) == t[i].made, "%s %ls: %s", what[t[i].call], n, t[i].made ? "not made" : "a file or folder of that name");
        CHECK(there(other) == !(t[i].call == ONTO && t[i].ok) && !there(moved), "%s %ls moved a file", what[t[i].call], n);
        swprintf(d, MAX_PATH, L"\\\\?\\%ls%ls", sub, base);
        if (!DeleteFileW(d)) RemoveDirectoryW(d);
    }
    /* SHCreateDirectoryEx in a folder (run17 sweep215 devname.SHCreateDirectoryExW) */
    swprintf(d, MAX_PATH, L"%lsNUL", sub);
    CHECK(!SHCreateDirectoryExW(NULL, d, NULL) && !listed(sub, L"NUL"), "SHCreateDirectoryExW of NUL");
    swprintf(d, MAX_PATH, L"%lsNUL\\sub", sub);
    CHECK(SHCreateDirectoryExW(NULL, d, NULL) == 3 && !listed(sub, L"NUL"), "SHCreateDirectoryExW of NUL\\sub");
    swprintf(d, MAX_PATH, L"%lsmissing\\NUL", sub);
    CHECK(!SHCreateDirectoryExW(NULL, d, NULL), "SHCreateDirectoryExW of missing\\NUL");
    swprintf(d, MAX_PATH, L"%lsmissing\\", sub);
    CHECK(there(d) && !listed(d, L"NUL"), "SHCreateDirectoryExW made missing\\NUL, or not missing");
    /* ReplaceFile looks at the two files before the backup */
    swprintf(d, MAX_PATH, L"%lsNUL", sub);
    for (int i = 0; i < 2; i++) {
        SetLastError(KEPT);
        CHECK(!ReplaceFileW(i ? r : moved, i ? moved : s, d, 0, NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND, "ReplaceFileW, %s missing, backup NUL: %lu", i ? "replacement" : "replaced file", GetLastError());
    }
    SetCurrentDirectoryW(L"C:\\");
    CHECK(GetFileAttributesExW(r, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == 3 && there(s), "ReplaceFileW moved files and failed");
}

/* besides there and old the folder D (with a '\\' at the end) holds this name and nothing else (NULL: nothing) */
static int only(const WCHAR *D, const WCHAR *extra)
{
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH];
    int seen = 0, more = 0;
    swprintf(pat, MAX_PATH, L"%ls*", D);
    HANDLE h = FindFirstFileW(pat, &fd);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFile: %lu", GetLastError());
    do {
        if (*fd.cFileName == '.' || !_wcsicmp(fd.cFileName, L"there") || !_wcsicmp(fd.cFileName, L"old")) continue;
        if (extra && !_wcsicmp(fd.cFileName, extra)) seen++; else more++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return !more && seen == !!extra;
}
/* all of run17 sweep215 devname: a file "there" (to be replaced) and a file "old" (the replacement, the one that is linked) in D, and each new
 * name; a '\\' in front: with the path of D, else alone from D */
#define NONE 0x10000        /* success, nothing made */
#define UP 0x20000          /* success, only the folder "missing" */
#define NA 0x30000          /* not asked */
static void t_new_names(void)
{
    static const char *const what[] = { "CreateSymbolicLinkW 2", "CreateSymbolicLinkW 3", "SHCreateDirectoryExW", "CreateDirectoryW", "ReplaceFileW backup",
        "CreateHardLinkW", "ReplaceFileW backup, replaced missing", "ReplaceFileW backup, replacement missing", "CreateHardLinkW, existing missing" };
    static const struct { const WCHAR *n; DWORD want[6]; } t[] = {   /* 0: made, else the error */
        { L"\\NUL",           { 1,   1, NONE, NONE, 1175, 17 } },
        { L"NUL",             { 1,   1, NA,   NONE, 1175, 17 } },
        { L"\\nul.txt",       { 0,   0, 0,    0,    0,    0 } },
        { L"\\com7",          { 0,   0, 0,    0,    0,    0 } },
        { L"\\aux",           { 0,   0, 0,    0,    0,    0 } },
        { L"com7",            { 2,   2, NA,   267,  1175, 2 } },
        { L"con",             { 5,   5, NA,   267,  1175, 87 } },
        { L"conin$",          { 5,   5, NA,   NONE, 1175, 17 } },
        { L"conout$",         { 5,   5, NA,   NONE, 1175, 17 } },
        { L"\\missing\\NUL",  { 3,   3, UP,   3,    3,    3 } },
        { L"\\NUL\\",         { 267, 0, 0,    0,    0,    0 } },
        { L"\\NUL\\sub",      { 3,   3, 3,    3,    1175, 3 } },
        { L"\\conout$",       { 0,   0, 0,    0,    0,    0 } },
        { L"nul.txt",         { 0,   0, NA,   0,    0,    0 } },
        { L"\\NUL:",          { 1,   1, NONE, NONE, 1175, 17 } },
    };
    WCHAR D[MAX_PATH], r[MAX_PATH], s[MAX_PATH], d[MAX_PATH], extra[32];
    int rows = 0;
    wcscpy(D, in_dir(L"names\\")); wcscpy(r, in_dir(L"names\\there")); wcscpy(s, in_dir(L"names\\old"));
    CHECK(CreateDirectoryW(D, NULL) && SetCurrentDirectoryW(D), "a folder: %lu", GetLastError());
    for (int i = 0; i < 15 * 9; i++) {
        const WCHAR *n = t[i / 9].n;
        const int call = i % 9, missing = call < 6 ? 0 : call == 6 ? 1 : 2;   /* there; old */
        const DWORD want = missing ? 2 : t[i / 9].want[call];
        if (want == NA) continue;
        rows++;
        if (missing != 1) put(r, "THERE", 5);
        if (missing != 2) put(s, "OLD", 3);
        swprintf(d, MAX_PATH, L"%ls%ls", *n == '\\' ? D : L"", n + (*n == '\\'));
        wcscpy(extra, n + (*n == '\\'));
        extra[wcscspn(extra, L"\\")] = 0;   /* (for "missing\NUL" it is the folder "missing") */
        DWORD got = 0, e;
        BOOL ok;
        SetLastError(KEPT);
        switch (call) {
        case 0: case 1: ok = CreateSymbolicLinkW(d, s, call + 2); break;
        case 2: ok = !(got = SHCreateDirectoryExW(NULL, d, NULL)); break;
        case 3: ok = CreateDirectoryW(d, NULL); break;
        case 4: case 6: case 7: ok = ReplaceFileW(r, s, d, 0, NULL, NULL); break;
        default: ok = CreateHardLinkW(d, s, NULL); break;
        }
        e = GetLastError();
        const BOOL good = !want || want >= NONE, made = !want || want == UP, moved = call == 4 && good;
        CHECK(!ok == !good && e == (!good ? want : moved ? 203 : call < 3 ? 0 : KEPT) && (call != 2 || got == (good ? 0 : want)), "%s %ls: %d, error %lu, not %d, %lu", what[call], n, ok, e, good, good ? 0 : want);
        CHECK(only(D, made ? extra : NULL), "%s %ls: %ls", what[call], n, made ? L"not made, or more than that" : L"something was made");
        CHECK(moved ? holds(r, "OLD") && !there(s) : (missing == 1 ? !there(r) : holds(r, "THERE")) && (missing == 2 ? !there(s) : holds(s, "OLD")), "%s %ls: the files afterwards", what[call], n);
        swprintf(d, MAX_PATH, L"\\\\?\\%ls%ls", D, extra);
        CHECK(!made || call < 4 || holds(d, call == 4 ? "THERE" : "OLD"), "%s %ls: the new file", what[call], n);
        if (!DeleteFileW(d)) RemoveDirectoryW(d);
        DeleteFileW(r); DeleteFileW(s);
    }
    CHECK(rows == 129, "%d rows", rows);
    /* the existing file with a '\' at the end (run16 sweep208 paths.CreateHardLinkW.target) */
    put(s, "OLD", 3);
    swprintf(d, MAX_PATH, L"%ls\\", s);
    SetLastError(KEPT);
    CHECK(!CreateHardLinkW(r, d, NULL) && GetLastError() == 267 && !there(r), "CreateHardLinkW of old\\: %lu", GetLastError());
    DeleteFileW(s);
    SetCurrentDirectoryW(L"C:\\");
}
/* ---- ReplaceFile loses no contents: the backup is one of the two files under any spelling (RH-20, ANSI3-1), or a file is on another volume
 * (ANSI3-2), or the backup is what a link leads to that stands for one of the files (ANSI4-1). Recorded: every spelling and the backups that are
 * another link (run18 sweep222 backup), 1176 and 1175 for the other volume (run2 sweep113). The codes for ANSI4-1 follow from them. */
static void t_replace_itself(void)
{
    static const WCHAR far_file[] = L"Z:\\dev\\shm\\tt_ansi_paths_far";
    WCHAR D[MAX_PATH], lk[MAX_PATH], r[MAX_PATH], s[MAX_PATH], b[MAX_PATH], full[4][MAX_PATH], link[2][MAX_PATH], b2[MAX_PATH], t2[MAX_PATH];
    wcscpy(D, in_dir(L"itself\\")); wcscpy(lk, in_dir(L"itself_link"));
    CHECK(CreateDirectoryW(D, NULL) && SetCurrentDirectoryW(D) && CreateSymbolicLinkW(lk, L"itself", 3), "folders: %lu", GetLastError());
    for (int i = 0; i < 2; i++) {
        swprintf(full[i], MAX_PATH, L"%ls%ls", D, i ? L"old" : L"there");
        swprintf(full[2 + i], MAX_PATH, L"\\\\?\\%ls", full[i]);
        swprintf(link[i], MAX_PATH, L"%ls\\%ls", lk, i ? L"old" : L"there");
    }
    wcscpy(r, full[0]); wcscpy(s, full[1]);
    const struct { const WCHAR *backup; DWORD err; } t[] = {
        { L"there", 1176 }, { L"THERE", 1176 }, { L".\\there", 1176 }, { full[0], 1176 }, { link[0], 1176 }, { L"there::$DATA", 1175 }, { L"there:x", 1175 },
        { L"there ", 1176 }, { full[2], 1176 }, { L"old ", 1175 }, { full[3], 1175 },
        { L"old", 1175 }, { L"OLD", 1175 }, { L".\\old", 1175 }, { full[1], 1175 }, { link[1], 1175 }, { L"old::$DATA", 1175 }, { L"old:x", 1175 },
    };
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        put(r, "THERE", 5); put(s, "OLD", 3);
        SetLastError(KEPT);
        BOOL ok = ReplaceFileW(i & 1 ? L"there" : r, s, t[i].backup, 0, NULL, NULL);
        CHECK(!ok && GetLastError() == t[i].err, "backup %ls: %d, error %lu, not %lu", t[i].backup, ok, GetLastError(), t[i].err);
        CHECK(holds(r, "THERE") && holds(s, "OLD") && only(D, NULL), "backup %ls: contents are lost", t[i].backup);
    }
    /* another link of the replaced file, then of the replacement, is another name: the backup */
    swprintf(b, MAX_PATH, L"%lsother", D);
    for (int i = 0; i < 4; i++) {
        const WCHAR *of = i & 1 ? s : r;
        put(r, "THERE", 5); put(s, "OLD", 3);
        DeleteFileW(b);
        CHECK(i & 2 ? CreateSymbolicLinkW(b, of, 2) : CreateHardLinkW(b, of, NULL), "link %d: %lu", i, GetLastError());
        CHECK(ReplaceFileW(r, s, b, 0, NULL, NULL) && holds(r, "OLD") && holds(b, "THERE") && !there(s) && only(D, L"other"), "backup is another link, %d: %lu", i, GetLastError());
    }
    DeleteFileW(b);
    /* one of the two files is a link, and the backup is what it leads to; then a link on the way there. "other" holds the contents */
    wcscpy(b2, in_dir(L"via")); swprintf(t2, MAX_PATH, L"%lsother", D);
    for (int i = 0; i < 4; i++) {
        const WCHAR *l = i & 1 ? s : r;
        DeleteFileW(r); DeleteFileW(s); DeleteFileW(b2);
        put(r, "THERE", 5); put(s, "OLD", 3);
        DeleteFileW(l);
        put(t2, i & 1 ? "OLD" : "THERE", i & 1 ? 3 : 5);
        CHECK(CreateSymbolicLinkW(b2, t2, 2) && CreateSymbolicLinkW(l, i & 2 ? b2 : t2, 2), "links: %lu", GetLastError());
        SetLastError(KEPT);
        BOOL ok = ReplaceFileW(r, s, i & 2 ? b2 : t2, 0, NULL, NULL);
        CHECK(!ok && GetLastError() == (i & 1 ? 1175 : 1176), "backup is behind the link %ls: %d, error %lu", i & 1 ? L"old" : L"there", ok, GetLastError());
        CHECK(holds(r, "THERE") && holds(s, "OLD") && holds(t2, i & 1 ? "OLD" : "THERE") && holds(b2, i & 1 ? "OLD" : "THERE") && only(D, L"other"), "backup is behind the link %ls: contents are lost", i & 1 ? L"old" : L"there");
    }
    DeleteFileW(r); DeleteFileW(s); DeleteFileW(b2); DeleteFileW(t2);
    /* an empty backup name (not recorded, the answer stays as it was) */
    put(r, "THERE", 5); put(s, "OLD", 3);
    SetLastError(KEPT);
    CHECK(!ReplaceFileW(r, s, L"", 0, NULL, NULL) && GetLastError() == 3 && holds(r, "THERE") && holds(s, "OLD"), "an empty backup name: %lu", GetLastError());
    /* the replacement, then the backup on another volume; the older backup stays */
    put(r, "THERE", 5); put(b, "BAK", 3); put(far_file, "FAR", 3);
    SetLastError(KEPT);
    CHECK(!ReplaceFileW(r, far_file, b, 0, NULL, NULL) && GetLastError() == 1176, "replacement on another volume: %lu", GetLastError());
    CHECK(holds(r, "THERE") && holds(b, "BAK") && holds(far_file, "FAR"), "replacement on another volume: contents are lost");
    put(r, "THERE", 5); put(s, "OLD", 3);
    SetLastError(KEPT);
    CHECK(!ReplaceFileW(r, s, far_file, 0, NULL, NULL) && GetLastError() == 1175, "backup on another volume: %lu", GetLastError());
    CHECK(holds(r, "THERE") && holds(s, "OLD") && holds(far_file, "FAR"), "backup on another volume: contents are lost");
    DeleteFileW(far_file);
    swprintf(b2, MAX_PATH, L"%lsnone\\there", D);
    SetLastError(KEPT);
    CHECK(!ReplaceFileW(b2, s, NULL, 0, NULL, NULL) && GetLastError() == 3, "the folder of the replaced file is missing: %lu", GetLastError());
    SetCurrentDirectoryW(L"C:\\");
    RemoveDirectoryW(lk);
}

/* ---- ReplaceFile when the replacement cannot leave its folder, on the same volume: all files stay as they were, the older backup too (ANSI4-2).
 * "1176: they keep their names" is what Microsoft writes, not recorded. */
static void t_replace_refused(void)
{
    WCHAR D[MAX_PATH - 20], r[MAX_PATH], s[MAX_PATH], b[MAX_PATH];
    if (!GetEnvironmentVariableW(L"TT_TEST_CLOSED", D, MAX_PATH - 20)) { CHECK(0, "TT_TEST_CLOSED is not set"); return; }
    swprintf(r, MAX_PATH, L"%ls\\there", D); swprintf(b, MAX_PATH, L"%ls\\bak", D); swprintf(s, MAX_PATH, L"%ls\\closed\\old", D);
    wcscat(D, L"\\");
    for (int i = 0; i < 3; i++) {   /* an older backup, a new one, none */
        put(r, "THERE", 5);
        if (!i) put(b, "BAK", 3); else DeleteFileW(b);
        CHECK(holds(s, "OLD") && !MoveFileExW(s, b, MOVEFILE_REPLACE_EXISTING), "the folder is not closed, or old is not there");
        SetLastError(KEPT);
        BOOL ok = ReplaceFileW(r, s, i < 2 ? b : NULL, 0, NULL, NULL);
        CHECK(!ok && GetLastError() == 1176, "the second step refused, %d: %d, error %lu", i, ok, GetLastError());
        CHECK(holds(r, "THERE") && holds(s, "OLD") && (i ? !there(b) : holds(b, "BAK")), "the second step refused, %d: contents are lost", i);
        /* no other name is left behind */
        WIN32_FIND_DATAW fd;
        WCHAR pat[MAX_PATH];
        int n = 0;
        swprintf(pat, MAX_PATH, L"%ls*", D);
        HANDLE h = FindFirstFileW(pat, &fd);
        do n++; while (FindNextFileW(h, &fd));
        FindClose(h);
        CHECK(n == 4 + !i, "the second step refused, %d: %d names", i, n);
    }
    /* the older backup is replaced and nothing else stays (as t_new_names, with one there before) */
    swprintf(s, MAX_PATH, L"%lsnew", D);
    put(r, "THERE", 5); put(s, "OLD", 3); put(b, "BAK", 3);
    CHECK(ReplaceFileW(r, s, b, 0, NULL, NULL) && holds(r, "OLD") && holds(b, "THERE") && !there(s), "over an older backup: %lu", GetLastError());
    DeleteFileW(r); DeleteFileW(b);
    CHECK(only(D, L"closed"), "over an older backup: another name is left");
}

/* ---- a folder outside the ANSI code page whose best fit is the name of another folder: that one stays as it is */
static void t_best_fit(void)
{
    static const BYTE packed[] = { 'S','Z','D','D',0x88,0xF0,0x27,0x33,'A','1', 1,0,0,0, 1,'r' };
    static const UINT modes[] = { OF_READ, OF_WRITE, OF_READWRITE, OF_CREATE, OF_DELETE, OF_EXIST };
    static const char *const how[] = { "OpenFile", "LZOpenFileA", "LZOpenFileW" };
    WCHAR right[MAX_PATH], wrong[MAX_PATH], f[MAX_PATH], g[MAX_PATH], out[MAX_PATH];
    OFSTRUCT of;
    BYTE other[sizeof packed], b[2] = "";
    char c[8] = "L", v[] = "v.dat", p[] = "p.tx1";
    int h;
    WCHAR odd = 0x141;   /* L with stroke; else the first character that becomes a plain letter (UTF-8 has none) */
#define FITS (WideCharToMultiByte(CP_ACP, 0, &odd, 1, c, 8, NULL, NULL) == 1 && (BYTE)((c[0] | 0x20) - 'a') < 26)
    if (GetACP() != CP_UTF8 && !FITS) for (odd = 0xA1; odd && !FITS; odd++) {}
    CHECK(odd, "no character with a best fit in code page %u", GetACP());
    swprintf(right, MAX_PATH, L"C:\\bf_%lc\\", odd);
    swprintf(wrong, MAX_PATH, L"C:\\bf_%c\\", GetACP() == CP_UTF8 ? 'L' : c[0]);
    CHECK(CreateDirectoryW(right, NULL) && CreateDirectoryW(wrong, NULL), "folders: %lu", GetLastError());
    swprintf(f, MAX_PATH, L"%lsv.dat", right); swprintf(g, MAX_PATH, L"%lsv.dat", wrong);
    for (int i = 0; i < 18; i++) {
        UINT mode = modes[i % 6];
        put(f, "right", 5); put(g, "wrong", 5);
        SetCurrentDirectoryW(i / 6 == 2 ? L"C:\\" : right);
        h = i / 6 == 0 ? OpenFile(v, &of, mode) : i / 6 == 1 ? LZOpenFileA(v, &of, mode) : LZOpenFileW(f, &of, mode);
        CHECK(mode == OF_DELETE || mode == OF_EXIST ? h == (i / 6 == 0) : h >= 0 && same_file((HANDLE)(LONG_PTR)h, f), "%s, mode %x: %d, error %u, %s", how[i / 6], mode, h, of.nErrCode, hex((char *)of.szPathName));
        if (h > 1) _lclose(h);
        CHECK(mode == OF_DELETE ? !there(f) : holds(f, mode == OF_CREATE ? "" : "right"), "%s, mode %x: the file named", how[i / 6], mode);
        CHECK(holds(g, "wrong"), "%s, mode %x changed the other folder's file", how[i / 6], mode);
    }
    SetCurrentDirectoryW(right);
    memcpy(other, packed, sizeof packed);
    other[9] = '2'; other[15] = 'w';
    swprintf(f, MAX_PATH, L"%lsp.tx_", right); swprintf(g, MAX_PATH, L"%lsp.tx_", wrong);
    put(f, packed, sizeof packed); put(g, other, sizeof other);
    swprintf(g, MAX_PATH, L"%lsp.tx1", right);
    for (int i = 0; i < 2; i++) {
        h = i ? LZOpenFileW(g, &of, OF_READ) : LZOpenFileA(p, &of, OF_READ);
        CHECK(h >= 0 && LZRead(h, (char *)b, 1) == 1 && b[0] == 'r', "%s, packed: %d, error %u, %c", how[i + 1], h, of.nErrCode, b[0]);
        if (h >= 0) LZClose(h);
    }
    out[0] = 0;
    GetExpandedNameW(f, out);
    CHECK(!wcscmp(out, g), "GetExpandedNameW: %s", hex(cv(CP_UTF8, out)));
    SetCurrentDirectoryW(L"C:\\");
    wipe(right); wipe(wrong);
}

/* ---- DUP-2: the child is a copy of this program in a folder of that name */
typedef struct {
    HANDLE Section; void *MappedBase, *ImageBase; ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, NameOffset; char FullPathName[256];
} MODINFO;
/* got holds want, or as many whole characters of it as fit into cap bytes with the 0 */
static int fits(const char *got, const WCHAR *want, size_t cap)
{
    WCHAR back[MAX_PATH * 2];
    const char *a = A(want);
    if (strlen(a) < cap) return !strcmp(got, a);
    size_t n = strnlen(got, cap);
    if (n >= cap || n + 4 < cap) return 0;
    int k = MultiByteToWideChar(CP_ACP, GetACP() == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0, got, -1, back, MAX_PATH * 2);
    return k > 1 && !wcsncmp(back, want, k - 1);
}
static int child(void)
{
    WCHAR self[MAX_PATH * 2];
    GetModuleFileNameW(NULL, self, MAX_PATH * 2);
    const WCHAR *base = wcsrchr(self, '\\') + 1;
    MODULEENTRY32 me = { .dwSize = sizeof me };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    CHECK(Module32First(s, &me), "Module32First: %lu", GetLastError());
    CHECK(fits(me.szModule, base, sizeof me.szModule), "szModule %s, not %s", hex(me.szModule), hex(A(base)));
    CHECK(fits(me.szExePath, self, sizeof me.szExePath), "szExePath %s, not %s", hex(me.szExePath), hex(A(self)));
    CloseHandle(s);
    static BYTE info[256 * 1024];
    HMODULE m = GetModuleHandleA("ntdll.dll");
    PROC(LONG, LdrQueryProcessModuleInformation, (void *, ULONG, ULONG *));
    LONG st = pLdrQueryProcessModuleInformation(info, sizeof info, NULL);
    const MODINFO *mi = (const MODINFO *)(info + sizeof(void *));
    CHECK(!st && fits(mi->FullPathName, self, sizeof mi->FullPathName), "LdrQueryProcessModuleInformation %lx: %s", st, hex(mi->FullPathName));
    size_t off = strlen(A(self)) - strlen(A(base));
    if (strlen(A(self)) < sizeof mi->FullPathName) CHECK(mi->NameOffset == off, "NameOffset %u, not %u", mi->NameOffset, (unsigned)off);
    return fails;
}
static HANDLE start(const WCHAR *exe, PROCESS_INFORMATION *pi)
{
    WCHAR self[MAX_PATH], cmd[] = L"x child";
    STARTUPINFOW si = { .cb = sizeof si };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(CopyFileW(self, exe, FALSE), "CopyFileW: %lu", GetLastError());
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, pi);
    CHECK(ok, "CreateProcessW: %lu", GetLastError());
    return ok ? pi->hProcess : NULL;
}
static void finish(PROCESS_INFORMATION *pi)
{
    DWORD code = 99;
    ResumeThread(pi->hThread);
    CHECK(WaitForSingleObject(pi->hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi->hProcess, &code) && !code, "the child: %lu failed checks", code);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
}
static void t_pdh_instances(void);
static void t_toolhelp(void)
{
    WCHAR exe[MAX_PATH], file[64];
    PROCESS_INFORMATION pi;
    swprintf(file, 64, L"%ls.exe", name);
    wcscpy(exe, in_dir(file));
    if (!start(exe, &pi)) return;
    PROCESSENTRY32 pe = { .dwSize = sizeof pe };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    BOOL more = Process32First(s, &pe);
    while (more && pe.th32ProcessID != pi.dwProcessId) more = Process32Next(s, &pe);
    CHECK(more && !strcmp(pe.szExeFile, A(file)), "Process32Next: %s, not %s", more ? hex(pe.szExeFile) : "no such process", hex(A(file)));
    CloseHandle(s);
    t_pdh_instances();
    finish(&pi);
    /* a path longer than the arrays: cut after a whole character */
    WCHAR deep[MAX_PATH * 2];
    wcscpy(deep, dir);
    while (wcslen(deep) < 190) {
        for (int i = 0; i < 30; i++) wcsncat(deep, name, 1);
        CHECK(CreateDirectoryW(deep, NULL), "CreateDirectoryW: %lu", GetLastError());
        wcscat(deep, L"\\");
    }
    wcscat(deep, L"d.exe");
    if (start(deep, &pi)) finish(&pi);
}

/* ---- the same mistake elsewhere */
static void t_pdh_instances(void)
{
    static char inst[64 * 1024], ctrs[64 * 1024];
    DWORD ci = sizeof inst, cc = sizeof ctrs;
    const char *want = A(name);
    int hit = 0;
    PDH_STATUS st = PdhEnumObjectItemsA(NULL, NULL, "Process", ctrs, &cc, inst, &ci, PERF_DETAIL_WIZARD, 0);
    for (const char *p = inst; !st && *p; p += strlen(p) + 1) hit |= !strcmp(p, want);
    CHECK(hit, "PdhEnumObjectItemsA %lx: no process %s", (long)st, hex(want));
    PDH_HQUERY q;
    PDH_HCOUNTER c;
    CHECK(!PdhOpenQueryA(NULL, 0, &q) && !PdhAddCounterA(q, "\\Process(*)\\ID Process", 0, &c) && !PdhCollectQueryData(q), "PdhAddCounterA(*)");
    static union { PDH_RAW_COUNTER_ITEM_A raw[1]; PDH_FMT_COUNTERVALUE_ITEM_A fmt[1]; char b[256 * 1024]; } u;
    for (int f = 0; f < 2; f++) {
        DWORD cb = 0, n = 0;
        st = f ? PdhGetFormattedCounterArrayA(c, PDH_FMT_LARGE, &cb, &n, NULL) : PdhGetRawCounterArrayA(c, &cb, &n, NULL);
        CHECK(st == (PDH_STATUS)PDH_MORE_DATA && cb < sizeof u, "size of the array %d: %lx", f, (long)st);
        DWORD size = f ? sizeof u.fmt[0] * n : sizeof u.raw[0] * n;
        st = f ? PdhGetFormattedCounterArrayA(c, PDH_FMT_LARGE, &cb, &n, u.fmt) : PdhGetRawCounterArrayA(c, &cb, &n, u.raw);
        hit = 0;
        for (DWORD i = 0; !st && i < n; i++) {
            const char *s = f ? u.fmt[i].szName : u.raw[i].szName;
            hit |= !strcmp(s, want);
            size += (DWORD)strlen(s) + 1;
        }
        CHECK(!st && hit, "the array %d %lx: no process %s", f, (long)st, hex(want));
        CHECK(size == cb, "the array %d: %lu bytes, said %lu", f, size, cb);
    }
    PdhCloseQuery(q);
}
static void t_pdh_paths(void)
{
    WCHAR path[128];
    static union { PDH_COUNTER_PATH_ELEMENTS_A el; PDH_COUNTER_INFO_A ia; PDH_COUNTER_INFO_W iw; char b[4096]; } u;
    PDH_HQUERY q;
    PDH_HCOUNTER ca, cw;
    DWORD cb = sizeof u;
    swprintf(path, 128, L"\\Process(%ls)\\ID Process", name);
    CHECK(!PdhParseCounterPathA(A(path), &u.el, &cb, 0) && !strcmp(u.el.szInstanceName, A(name)) && !strcmp(u.el.szCounterName, "ID Process"),
          "PdhParseCounterPathA: %s", hex(u.el.szInstanceName));
    PdhOpenQueryA(NULL, 0, &q);
    CHECK(!PdhAddCounterA(q, A(path), 0, &ca) && !PdhAddCounterW(q, path, 0, &cw), "PdhAddCounter");
    cb = sizeof u;
    CHECK(!PdhGetCounterInfoW(ca, FALSE, &cb, &u.iw) && !wcscmp(u.iw.szInstanceName, name), "added with A, asked with W: %s", hex(cv(CP_UTF8, u.iw.szInstanceName)));
    DWORD need = 0;
    CHECK(PdhGetCounterInfoA(cw, FALSE, &need, NULL) == (PDH_STATUS)PDH_MORE_DATA, "size");
    memset(&u, '#', sizeof u);
    cb = need;
    CHECK(!PdhGetCounterInfoA(cw, FALSE, &cb, &u.ia) && !strcmp(u.ia.szInstanceName, A(name)), "added with W, asked with A: %s", hex(u.ia.szInstanceName));
    CHECK(cb == need && u.b[need] == '#' && u.b[need - 1] == 0, "PdhGetCounterInfoA: %lu bytes, said %lu", cb, need);
    PdhCloseQuery(q);
    PDH_COUNTER_PATH_ELEMENTS_A el = { NULL, (char *)"Process", (char *)A(name), NULL, 0, (char *)"ID Process" };
    char got[256];
    cb = sizeof got;
    CHECK(!PdhMakeCounterPathA(&el, got, &cb, 0) && strstr(got, A(path)) && cb == strlen(got) + 1, "PdhMakeCounterPathA %lu: %s", cb, hex(got));
    DWORD index = 0;
    cb = 64;
    CHECK(!PdhParseInstanceNameA(A(name), got, &cb, got + 100, &(DWORD){ 64 }, &index) && !strcmp(got, A(name)) && cb == strlen(A(name)) + 1, "PdhParseInstanceNameA: %s", hex(got));
}
static void t_msdelta(void)
{
    typedef struct { const void *p; SIZE_T n; BOOL edit; } IN_;
    typedef struct { DWORD n; BYTE v[32]; } HASH;
    typedef struct { INT64 types, type, flags; SIZE_T size; FILETIME time; DWORD alg; HASH hash; } INFO;
    HMODULE m = LoadLibraryA("msdelta.dll");
    PROC(BOOL, CreateDeltaA, (INT64, INT64, INT64, LPCSTR, LPCSTR, LPCSTR, LPCSTR, IN_, const FILETIME *, DWORD, LPCSTR));
    PROC(BOOL, ApplyDeltaA, (INT64, LPCSTR, LPCSTR, LPCSTR));
    PROC(BOOL, GetDeltaSignatureA, (INT64, DWORD, LPCSTR, HASH *));
    PROC(BOOL, GetDeltaSignatureW, (INT64, DWORD, LPCWSTR, HASH *));
    PROC(BOOL, GetDeltaInfoA, (LPCSTR, INFO *));
    HASH a = { 0 }, w = { 0 };
    INFO info = { 0 };
    IN_ none = { 0 };
    put(in_dir(L"src"), "one two three", 13); put(in_dir(L"tgt"), "one two four", 12);
    CHECK(pCreateDeltaA(1, 0, 0, A(in_dir(L"src")), A(in_dir(L"tgt")), NULL, NULL, none, NULL, 0x8004, A(in_dir(L"delta"))), "CreateDeltaA: %lu", GetLastError());
    CHECK(there(in_dir(L"delta")) && pApplyDeltaA(0, A(in_dir(L"src")), A(in_dir(L"delta")), A(in_dir(L"out"))) && there(in_dir(L"out")), "ApplyDeltaA: %lu", GetLastError());
    CHECK(pGetDeltaSignatureW(1, 0x8004, in_dir(L"tgt"), &w) && pGetDeltaSignatureA(1, 0x8004, A(in_dir(L"tgt")), &a) && a.n == 20 && !memcmp(&a, &w, sizeof a), "GetDeltaSignatureA: %lu", GetLastError());
    CHECK(pGetDeltaInfoA(A(in_dir(L"delta")), &info) && info.size == 12 && !memcmp(&info.hash, &w, sizeof w), "GetDeltaInfoA: %lu, size %lu", GetLastError(), (DWORD)info.size);
}
static void t_inseng_odbcbcp(void)
{
    HMODULE m = LoadLibraryA("inseng.dll");
    PROC(HRESULT, DownloadFile, (LPCSTR, LPCSTR, HWND, BOOL));
    put(in_dir(L"from"), "data", 4);
    HRESULT hr = pDownloadFile(A(in_dir(L"from")), A(in_dir(L"dl")), NULL, 0);
    CHECK(!hr && holds(in_dir(L"dl"), "data"), "DownloadFile: %lx", hr);
    m = LoadLibraryA("odbcbcp.dll");
    HANDLE db = (HANDLE)0x1440;
    LONG n = 0;
    PROC(INT, bcp_initA, (HANDLE, LPCSTR, LPCSTR, LPCSTR, INT));
    PROC(INT, bcp_exec, (HANDLE, LONG *));
    PROC(INT, bcp_writefmtA, (HANDLE, LPCSTR));
    PROC(INT, bcp_readfmtA, (HANDLE, LPCSTR));
    PROC(LONG, bcp_done, (HANDLE));
    CHECK(pbcp_initA(db, "t", A(in_dir(L"rows")), NULL, 2 /* DB_OUT */) == 1 && pbcp_exec(db, &n) == 1 && there(in_dir(L"rows")), "bcp_initA: no file");
    CHECK(pbcp_writefmtA(db, A(in_dir(L"fmt"))) == 1 && there(in_dir(L"fmt")), "bcp_writefmtA: no file");
    put(in_dir(L"fmt2"), "10.0\n0\n", 7);
    CHECK(pbcp_readfmtA(db, A(in_dir(L"fmt2"))) == 1, "bcp_readfmtA does not find the file");
    pbcp_done(db);
}
/* a font whose family has that name: Arial with another name table entry */
static void t_gdiplus(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    struct { UINT32 v; void *cb; BOOL a, b; } in = { 1 };
    ULONG_PTR tok = 0;
    void *font = NULL, *fam = NULL;
    WCHAR got[LF_FACESIZE] = L"";
    PROC(int, GdiplusStartup, (ULONG_PTR *, const void *, void *));
    PROC(void, GdiplusShutdown, (ULONG_PTR));
    PROC(int, GdipCreateFontFromLogfontA, (HDC, const LOGFONTA *, void **));
    PROC(int, GdipGetFamily, (void *, void **));
    PROC(int, GdipGetFamilyName, (void *, WCHAR *, LANGID));
    PROC(int, GdipDeleteFont, (void *));
    HDC dc = CreateCompatibleDC(NULL);
    HFONT arial = CreateFontW(-20, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial"), old = SelectObject(dc, arial);
    DWORD n = GetFontData(dc, 0, 0, NULL, 0);
    CHECK(n != GDI_ERROR && n > 100, "GetFontData: %lu", n);
    BYTE *d = calloc(1, n + 1);
    GetFontData(dc, 0, 0, d, n);
#define BE(p) ((p)[0] << 8 | (p)[1])
    for (int i = 0; i < BE(d + 4); i++) {
        const BYTE *t = d + 12 + 16 * i;
        if (memcmp(t, "name", 4)) continue;
        BYTE *nt = d + ((DWORD)BE(t + 8) << 16 | BE(t + 10)), *str = nt + BE(nt + 4);
        for (int r = 0; r < BE(nt + 2); r++) {
            BYTE *rec = nt + 6 + 12 * r, *s = str + BE(rec + 10);
            int id = BE(rec + 6), len = (int)wcslen(name) * 2;
            if (BE(rec) != 3 || (id != 1 && id != 4 && id != 16) || BE(rec + 8) < len) { rec[7] = 99; continue; }   /* (99: no name we know) */
            for (int k = 0; k < len / 2; k++) { s[2 * k] = (BYTE)(name[k] >> 8); s[2 * k + 1] = (BYTE)name[k]; }
            rec[8] = 0; rec[9] = (BYTE)len;
        }
    }
    put(in_dir(L"f.ttf"), d, n);
    free(d);
    DeleteObject(SelectObject(dc, old));
    CHECK(AddFontResourceExA(A(in_dir(L"f.ttf")), FR_PRIVATE, NULL) == 1, "AddFontResourceExA");
    LOGFONTA lf = { .lfHeight = -20, .lfWeight = 400, .lfCharSet = DEFAULT_CHARSET };
    strcpy(lf.lfFaceName, A(name));
    CHECK(!pGdiplusStartup(&tok, &in, NULL), "GdiplusStartup");
    int st = pGdipCreateFontFromLogfontA(dc, &lf, &font);
    CHECK(!st && !pGdipGetFamily(font, &fam) && !pGdipGetFamilyName(fam, got, 0) && !wcscmp(got, name), "GdipCreateFontFromLogfontA %d: the family %s", st, hex(cv(CP_UTF8, got)));
    if (font) pGdipDeleteFont(font);
    pGdiplusShutdown(tok);
    RemoveFontResourceExW(in_dir(L"f.ttf"), FR_PRIVATE, NULL);
    DeleteDC(dc);
}
static void t_avicap(void)
{
    HMODULE m = LoadLibraryA("avicap32.dll");
    WCHAR got[64] = L"";
    PROC(HWND, capCreateCaptureWindowA, (LPCSTR, DWORD, int, int, int, int, HWND, int));
    HWND w = pcapCreateCaptureWindowA(A(name), WS_POPUP, 0, 0, 10, 10, NULL, 0);
    CHECK(w && GetWindowTextW(w, got, 64) == (int)wcslen(name) && !wcscmp(got, name), "capCreateCaptureWindowA: %s", hex(cv(CP_UTF8, got)));
    if (w) DestroyWindow(w);
}
static void t_cfgmgr32(void)
{
    static const GUID g = { 0xE7A1D3C2, 0x1440, 0x4A5B, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HMODULE m = LoadLibraryA("cfgmgr32.dll");
    PROC(DWORD, CM_Locate_DevNodeA, (DWORD *, char *, ULONG));
    PROC(DWORD, CM_Register_Device_InterfaceA, (DWORD, const GUID *, LPCSTR, LPSTR, ULONG *, ULONG));
    PROC(DWORD, CM_Register_Device_InterfaceW, (DWORD, const GUID *, LPCWSTR, LPWSTR, ULONG *, ULONG));
    PROC(DWORD, CM_Unregister_Device_InterfaceA, (LPCSTR, ULONG));
    PROC(DWORD, CM_Unregister_Device_InterfaceW, (LPCWSTR, ULONG));
    DWORD dn = 0;
    WCHAR w[512] = L"";
    char a[1024] = "";
    ULONG nw = 512, na = 0;
    CHECK(!pCM_Locate_DevNodeA(&dn, NULL, 0), "CM_Locate_DevNodeA");
    CHECK(!pCM_Register_Device_InterfaceW(dn, &g, name, w, &nw, 0) && !pCM_Unregister_Device_InterfaceW(w, 0), "CM_Register_Device_InterfaceW");
    DWORD r = pCM_Register_Device_InterfaceA(dn, &g, A(name), NULL, &na, 0), len = (DWORD)strlen(A(w));
    CHECK(r == 0x1A /* CR_BUFFER_SMALL */ && na == len + 1, "the size: %lx, %lu, not %lu", r, na, len + 1);
    na = sizeof a;
    r = pCM_Register_Device_InterfaceA(dn, &g, A(name), a, &na, 0);
    CHECK(!r && na == len + 1 && !strcmp(a, A(w)), "CM_Register_Device_InterfaceA %lx, %lu: %s, not %s", r, na, hex(a), hex(A(w)));
    r = pCM_Unregister_Device_InterfaceA(A(w), 0);
    CHECK(!r && pCM_Unregister_Device_InterfaceW(w, 0), "CM_Unregister_Device_InterfaceA %lx", r);
}
static void t_jsproxy(void)
{
    static const char pac[] = "function FindProxyForURL(u, h) { return \"PROXY p:1\"; }";
    HMODULE m = LoadLibraryA("jsproxy.dll");
    char *proxy = NULL;
    DWORD n = 0;
    PROC(BOOL, InternetInitializeAutoProxyDllEx, (DWORD, LPSTR, LPSTR, void *, void *));
    PROC(BOOL, InternetDeInitializeAutoProxyDllEx, (LPSTR, DWORD));
    PROC(BOOL, InternetGetProxyInfoEx, (LPCSTR, DWORD, LPSTR, DWORD, LPSTR *, DWORD *));
    put(in_dir(L"p.pac"), pac, sizeof pac - 1);
    CHECK(pInternetInitializeAutoProxyDllEx(0, (char *)A(in_dir(L"p.pac")), NULL, NULL, NULL), "InternetInitializeAutoProxyDllEx: %lu", GetLastError());
    CHECK(pInternetGetProxyInfoEx("http://a.b/", 11, (char *)"a.b", 3, &proxy, &n) && proxy && !strcmp(proxy, "PROXY p:1"), "InternetGetProxyInfoEx: %s", proxy ? proxy : "none");
    if (proxy) GlobalFree(proxy);
    pInternetDeInitializeAutoProxyDllEx(NULL, 0);
}
static void t_npptools(void)
{
    HMODULE m = LoadLibraryA("npptools.dll");
    void *b = NULL, *back = NULL;
    PROC(DWORD, CreateBlob, (void **));
    PROC(DWORD, DestroyBlob, (void *));
    PROC(DWORD, SetStringInBlob, (void *, LPCSTR, LPCSTR, LPCSTR, LPCSTR));
    PROC(DWORD, WriteBlobToFile, (void *, LPCSTR));
    PROC(DWORD, ReadBlobFromFile, (void **, LPCSTR));
    PROC(DWORD, WriteCrackedBlobToFile, (void *, LPCSTR));
    CHECK(!pCreateBlob(&b) && !pSetStringInBlob(b, "O", "C", "T", "v"), "CreateBlob");
    CHECK(!pWriteBlobToFile(b, A(in_dir(L"blob"))) && there(in_dir(L"blob")), "WriteBlobToFile");
    CHECK(!pReadBlobFromFile(&back, A(in_dir(L"blob"))) && back, "ReadBlobFromFile");
    CHECK(!pWriteCrackedBlobToFile(b, A(in_dir(L"cracked"))) && there(in_dir(L"cracked")), "WriteCrackedBlobToFile");
    pDestroyBlob(b);
    if (back) pDestroyBlob(back);
}
/* the client's name as the server sees it, with A and with W */
static const RPC_SYNTAX_IDENTIFIER ndr = { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 } };
static const RPC_SYNTAX_IDENTIFIER rpc_if = { { 0x5E1A1440, 0x2122, 0x4C0D, { 0x9A, 0x31, 0x10, 0x17, 0x21, 0x22, 0x00, 0x02 } }, { 1, 0 } };
static int calls;
static void __RPC_STUB who_calls(PRPC_MESSAGE msg)
{
    RPC_AUTHZ_HANDLE pr;
    RPC_CSTR a = NULL;
    RPC_WSTR w = NULL;
    ULONG lv, sv, az;
    calls++;
    CHECK(!RpcBindingInqAuthClientA(msg->Handle, &pr, &a, &lv, &sv, &az) && !RpcBindingInqAuthClientW(msg->Handle, &pr, &w, &lv, &sv, &az), "RpcBindingInqAuthClient");
    CHECK(a && w && !strcmp((char *)a, A((WCHAR *)w)), "RpcBindingInqAuthClientA: %s, not %s", hex((char *)a), w ? hex(A((WCHAR *)w)) : "");
    if (a) RpcStringFreeA(&a);
    if (w) RpcStringFreeW(&w);
    msg->BufferLength = 0;
    I_RpcGetBuffer(msg);
}
static void t_rpc_client(void)
{
    static RPC_DISPATCH_FUNCTION fn[] = { who_calls };
    static RPC_DISPATCH_TABLE tab = { 1, fn, 0 };
    static RPC_SERVER_INTERFACE si;
    RPC_CLIENT_INTERFACE ci = { .Length = sizeof ci, .InterfaceId = rpc_if, .TransferSyntax = ndr };
    RPC_MESSAGE msg = { 0 };
    RPC_BINDING_HANDLE h = NULL;
    char ep[64], sb[128];
    si.Length = sizeof si; si.InterfaceId = rpc_if; si.TransferSyntax = ndr; si.DispatchTable = &tab;
    sprintf(ep, "\\pipe\\ansi1440_%lu", GetCurrentProcessId());
    sprintf(sb, "ncacn_np:[\\\\pipe\\\\ansi1440_%lu]", GetCurrentProcessId());
    CHECK(!RpcServerUseProtseqEpA((RPC_CSTR)"ncacn_np", 10, (RPC_CSTR)ep, NULL) && !RpcServerRegisterIf(&si, NULL, NULL) && !RpcServerListen(1, 10, TRUE), "the server");
    CHECK(!RpcBindingFromStringBindingA((RPC_CSTR)sb, &h) && !RpcBindingSetAuthInfoA(h, NULL, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0), "the client's binding");
    msg.Handle = h; msg.RpcInterfaceInformation = &ci; msg.BufferLength = 4;
    RPC_STATUS st = I_RpcGetBuffer(&msg);
    if (!st) { memcpy(msg.Buffer, "ping", 4); st = I_RpcSendReceive(&msg); }
    CHECK(!st && calls == 1, "the call: %ld, %d calls", (long)st, calls);
    if (!st) I_RpcFreeBuffer(&msg);
    RpcBindingFree(&h);
    /* an endpoint registered with A is the one W connects to, and the other way round */
    WCHAR wep[2][64], wsb[128];
    for (int i = 0; i < 2; i++) {
        RPC_CSTR as = NULL, aep = NULL;
        RPC_WSTR back = NULL;
        swprintf(wep[i], 64, L"ansi1440_%d_%ls", i, name);
        CHECK(!(i ? RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 10, (RPC_WSTR)wep[i], NULL) : RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)A(wep[i]), NULL)), "RpcServerUseProtseqEp %d", i);
        swprintf(wsb, 128, L"ncalrpc:[%ls]", wep[i]);
        CHECK(!RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)A(wep[i]), NULL, &as) && !strcmp((char *)as, A(wsb)), "RpcStringBindingComposeA: %s", hex((char *)as));
        CHECK(!RpcStringBindingParseA(as, NULL, NULL, NULL, &aep, NULL) && !strcmp((char *)aep, A(wep[i])), "RpcStringBindingParseA: %s", hex((char *)aep));
        CHECK(!(i ? RpcBindingFromStringBindingA(as, &h) : RpcBindingFromStringBindingW((RPC_WSTR)wsb, &h)), "RpcBindingFromStringBinding %d", i);
        RpcStringFreeA(&as);
        CHECK(!RpcMgmtIsServerListening(h), "endpoint %d is not found", i);
        CHECK(!RpcBindingToStringBindingA(h, &as) && !strcmp((char *)as, A(wsb)), "RpcBindingToStringBindingA: %s", hex((char *)as));
        CHECK(!RpcBindingToStringBindingW(h, &back) && !wcscmp((WCHAR *)back, wsb), "RpcBindingToStringBindingW %d", i);
        RpcStringFreeA(&as); RpcStringFreeA(&aep); RpcStringFreeW(&back);
        RpcBindingFree(&h);
    }
    /* the endpoint an interface names is in the ANSI code page too (RPCS-10) */
    char iep[64];
    swprintf(wep[0], 64, L"\\pipe\\ansi1440_if_%ls", name);
    strcpy(iep, A(wep[0]));
    RPC_PROTSEQ_ENDPOINT named = { (unsigned char *)"ncacn_np", (unsigned char *)iep };
    ci.RpcProtseqEndpointCount = 1; ci.RpcProtseqEndpoint = &named;
    CHECK(!RpcServerUseProtseqEpW((RPC_WSTR)L"ncacn_np", 10, (RPC_WSTR)wep[0], NULL), "RpcServerUseProtseqEpW");
    CHECK(!RpcBindingFromStringBindingA((RPC_CSTR)"ncacn_np:", &h) && !RpcBindingSetAuthInfoA(h, NULL, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0), "a binding without an endpoint");
    memset(&msg, 0, sizeof msg);
    msg.Handle = h; msg.RpcInterfaceInformation = &ci; msg.BufferLength = 4;
    st = I_RpcGetBuffer(&msg);
    if (!st) { memcpy(msg.Buffer, "ping", 4); st = I_RpcSendReceive(&msg); }
    CHECK(!st && calls == 2, "the call to the interface's endpoint: %ld, %d calls", (long)st, calls);
    if (!st) I_RpcFreeBuffer(&msg);
    RpcBindingFree(&h);
    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&si, NULL, FALSE);
}
static void t_rpc(void)
{
    RPC_CSTR a = NULL;
    RPC_WSTR w = NULL;
    CHECK(!RpcServerInqDefaultPrincNameA(RPC_C_AUTHN_WINNT, &a) && !RpcServerInqDefaultPrincNameW(RPC_C_AUTHN_WINNT, &w), "RpcServerInqDefaultPrincName");
    CHECK(a && w && !strcmp((char *)a, A((WCHAR *)w)), "RpcServerInqDefaultPrincNameA: %s, not %s", hex((char *)a), hex(A((WCHAR *)w)));
    RpcStringFreeA(&a); RpcStringFreeW(&w);
    /* a principal set with A is the same text for W, and the other way round */
    RPC_BINDING_HANDLE h = NULL;
    ULONG lv, sv, az;
    RPC_AUTH_IDENTITY_HANDLE id;
    CHECK(!RpcBindingFromStringBindingA((RPC_CSTR)"ncacn_ip_tcp:127.0.0.1[9]", &h), "RpcBindingFromStringBindingA");
    CHECK(!RpcBindingSetAuthInfoA(h, (RPC_CSTR)A(name), RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0) &&
          !RpcBindingInqAuthInfoW(h, &w, &lv, &sv, &id, &az) && !wcscmp((WCHAR *)w, name), "RpcBindingSetAuthInfoA: %s", hex(cv(CP_UTF8, w ? (WCHAR *)w : L"")));
    if (w) RpcStringFreeW(&w);
    CHECK(!RpcBindingSetAuthInfoW(h, (RPC_WSTR)name, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0) &&
          !RpcBindingInqAuthInfoA(h, &a, &lv, &sv, &id, &az) && !strcmp((char *)a, A(name)), "RpcBindingInqAuthInfoA: %s", hex((char *)a));
    if (a) RpcStringFreeA(&a);
    w = NULL;
    CHECK(!RpcBindingSetAuthInfoExA(h, (RPC_CSTR)A(name), RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, NULL) &&
          !RpcBindingInqAuthInfoW(h, &w, &lv, &sv, &id, &az) && !wcscmp((WCHAR *)w, name), "RpcBindingSetAuthInfoExA: %s", hex(cv(CP_UTF8, w ? (WCHAR *)w : L"")));
    if (w) RpcStringFreeW(&w);
    RpcBindingFree(&h);
}
static void t_regapi(void)
{
    HMODULE m = LoadLibraryA("regapi.dll");
    BYTE cfg[128] = { 0 };
    WCHAR w[256] = L"";
    char a[256] = "";
    PROC(HANDLE, RegOpenServerW, (const WCHAR *));
    PROC(DWORD, RegCloseServer, (HANDLE));
    PROC(DWORD, RegCdCreateA, (HANDLE, LPCSTR, BOOL, const void *, DWORD));
    PROC(DWORD, RegCdDeleteA, (HANDLE, LPCSTR));
    PROC(DWORD, RegCdEnumerateA, (HANDLE, DWORD *, DWORD *, char *, DWORD *));
    PROC(DWORD, RegCdEnumerateW, (HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *));
    PROC(DWORD, RegWinStationCreateW, (HANDLE, const WCHAR *, BOOL, const void *, DWORD));
    PROC(DWORD, RegWinStationDeleteA, (HANDLE, LPCSTR));
    PROC(DWORD, RegWinStationEnumerateA, (HANDLE, DWORD *, DWORD *, char *, DWORD *));
    HANDLE s = pRegOpenServerW(NULL);
    CHECK(!pRegCdCreateA(s, A(name), TRUE, cfg, sizeof cfg), "RegCdCreateA");
    DWORD i = 0, n = 0, cb = sizeof w;
    int hit = 0;
    CHECK(!pRegCdEnumerateW(s, &i, &n, w, &cb), "RegCdEnumerateW");
    for (const WCHAR *p = w; *p; p += wcslen(p) + 1) hit |= !wcscmp(p, name);
    CHECK(hit, "RegCdCreateA made another name");
    CHECK(!pRegWinStationCreateW(s, name, TRUE, cfg, sizeof cfg), "RegWinStationCreateW");
    for (int k = 0; k < 2; k++) {
        DWORD size = 1;
        i = n = hit = 0; cb = sizeof a;
        CHECK(!(k ? pRegWinStationEnumerateA : pRegCdEnumerateA)(s, &i, &n, a, &cb), "EnumerateA %d", k);
        for (const char *p = a; *p; p += strlen(p) + 1) { hit |= !strcmp(p, A(name)); size += (DWORD)strlen(p) + 1; }
        CHECK(hit && size == cb, "EnumerateA %d: %lu bytes, said %lu, found %d", k, size, cb, hit);
    }
    CHECK(!pRegCdDeleteA(s, A(name)) && !pRegWinStationDeleteA(s, A(name)), "DeleteA");
    /* made with W and found with A, made with A and found with W */
    static const char *const kind[] = { "Cd", "Pd", "Wd", "WinStation" };
    BYTE out[256];
    for (int k = 0; k < 4; k++) {
        char fn[32];
        DWORD got = 0;
#define KIND(what) (sprintf(fn, "Reg%s" what, kind[k]), (void *)GetProcAddress(m, fn))
        DWORD (WINAPI *cr_a)(HANDLE, LPCSTR, BOOL, const void *, DWORD) = KIND("CreateA"), (WINAPI *cr_w)(HANDLE, LPCWSTR, BOOL, const void *, DWORD) = KIND("CreateW");
        DWORD (WINAPI *q_a)(HANDLE, LPCSTR, void *, DWORD, DWORD *) = KIND("QueryA"), (WINAPI *q_w)(HANDLE, LPCWSTR, void *, DWORD, DWORD *) = KIND("QueryW");
        DWORD (WINAPI *del_a)(HANDLE, LPCSTR) = KIND("DeleteA"), (WINAPI *del_w)(HANDLE, LPCWSTR) = KIND("DeleteW");
        DWORD r = cr_w(s, name, TRUE, cfg, sizeof cfg), r2 = q_a(s, A(name), out, sizeof out, &got), r3 = del_a(s, A(name));
        CHECK(!r && !r2 && got == sizeof cfg && !r3, "%s made with W: QueryA %lu, DeleteA %lu", kind[k], r2, r3);
        del_w(s, name);
        got = 0;
        r = cr_a(s, A(name), TRUE, cfg, sizeof cfg); r2 = q_w(s, name, out, sizeof out, &got); r3 = del_w(s, name);
        CHECK(!r && !r2 && got == sizeof cfg && !r3, "%s made with A: QueryW %lu, DeleteW %lu", kind[k], r2, r3);
        del_a(s, A(name));
    }
    PROC(DWORD, RegWinStationSetSecurityA, (HANDLE, LPCSTR, const void *, DWORD));
    PROC(DWORD, RegWinStationSetSecurityW, (HANDLE, LPCWSTR, const void *, DWORD));
    PROC(DWORD, RegWinStationQuerySecurityA, (HANDLE, LPCSTR, void *, DWORD, DWORD *));
    PROC(DWORD, RegWinStationQuerySecurityW, (HANDLE, LPCWSTR, void *, DWORD, DWORD *));
    PROC(DWORD, RegConsoleShadowQueryA, (HANDLE, LPCSTR, DWORD *));
    static const BYTE sd[20] = { 1, 0, 1, 0x80 }, sd2[20] = { 1, 0, 2, 0x80 };   /* neither is the default */
    DWORD got = 0, shadow = 77;
    CHECK(!pRegWinStationCreateW(s, name, TRUE, cfg, sizeof cfg), "RegWinStationCreateW");
    CHECK(!pRegWinStationSetSecurityW(s, name, sd, sizeof sd) && !pRegWinStationQuerySecurityA(s, A(name), out, sizeof out, &got) && got == sizeof sd && !memcmp(out, sd, sizeof sd), "RegWinStationQuerySecurityA");
    CHECK(!pRegWinStationSetSecurityA(s, A(name), sd2, sizeof sd2) && !pRegWinStationQuerySecurityW(s, name, out, sizeof out, &got) && !memcmp(out, sd2, sizeof sd2), "RegWinStationSetSecurityA");
    CHECK(!pRegConsoleShadowQueryA(s, A(name), &shadow) && shadow != 77, "RegConsoleShadowQueryA");
    CHECK(!pRegWinStationDeleteA(s, A(name)), "RegWinStationDeleteA");
    pRegCloseServer(s);
    /* the name of the server comes back from no function: only that these two take it */
    PROC(HANDLE, RegOpenServerA, (LPCSTR));
    PROC(DWORD, RegDefaultUserConfigQueryA, (LPCSTR, void *, DWORD, DWORD *));
    static BYTE user[4096];
    s = pRegOpenServerA(A(name));
    CHECK(s && !pRegCloseServer(s) && !pRegDefaultUserConfigQueryA(A(name), user, sizeof user, &got), "RegOpenServerA, RegDefaultUserConfigQueryA");
}
static void t_wdscore(void)
{
    HMODULE m = LoadLibraryA("wdscore.dll");
    BYTE data[64] = { 0 };
    char a[64] = "";
    PROC(void *, WdsCreateBlackboard, (const WCHAR *, DWORD, DWORD));
    PROC(BOOL, WdsDestroyBlackboard, (void *));
    PROC(BOOL, WdsInitializeDataStringW, (void *, const WCHAR *));
    PROC(BOOL, WdsFreeData, (void *));
    PROC(BOOL, WdsSetBlackboardValue, (void *, const WCHAR *, const WCHAR *, const void *));
    PROC(BOOL, WdsGetBlackboardStringA, (void *, const WCHAR *, const WCHAR *, char *, DWORD));
    void *bb = pWdsCreateBlackboard(NULL, 1, 0);
    CHECK(pWdsInitializeDataStringW(data, name) && pWdsSetBlackboardValue(bb, L"N", L"K", data), "WdsSetBlackboardValue");
    CHECK(pWdsGetBlackboardStringA(bb, L"N", L"K", a, sizeof a) && !strcmp(a, A(name)), "WdsGetBlackboardStringA: %s", hex(a));
    pWdsFreeData(data);
    PROC(BOOL, WdsInitializeDataStringA, (void *, LPCSTR));
    PROC(BOOL, WdsGetBlackboardStringW, (void *, const WCHAR *, const WCHAR *, WCHAR *, DWORD));
    WCHAR w[64] = L"";
    memset(data, 0, sizeof data);
    CHECK(pWdsInitializeDataStringA(data, A(name)) && pWdsSetBlackboardValue(bb, L"N", L"A", data), "WdsSetBlackboardValue");
    CHECK(pWdsGetBlackboardStringW(bb, L"N", L"A", w, 64) && !wcscmp(w, name), "WdsGetBlackboardStringW: %s", hex(cv(CP_UTF8, w)));
    pWdsFreeData(data);
    pWdsDestroyBlackboard(bb);
    PROC(BOOL, WdsSetupLogInit, (HMODULE, DWORD, const WCHAR *));
    PROC(BOOL, WdsSetupLogDestroy, (void));
    PROC(BOOL, StartMajorTask, (const WCHAR *));
    PROC(BOOL, StartMinorTask, (const WCHAR *));
    PROC(const char *, GetMajorTaskA, (void));
    PROC(const char *, GetMinorTaskA, (void));
    PROC(BOOL, EndMajorTask, (void));
    PROC(BOOL, EndMinorTask, (void));
    CHECK(pWdsSetupLogInit(NULL, 0, NULL) && pStartMajorTask(name) && pStartMinorTask(name), "StartMajorTask");
    CHECK(!strcmp(pGetMajorTaskA(), A(name)), "GetMajorTaskA: %s", hex(pGetMajorTaskA()));
    CHECK(!strcmp(pGetMinorTaskA(), A(name)), "GetMinorTaskA: %s", hex(pGetMinorTaskA()));
    pEndMinorTask(); pEndMajorTask(); pWdsSetupLogDestroy();
}
static void t_inetcomm_atmlib(void)
{
    char a[MAX_PATH] = "";
    WCHAR cur[MAX_PATH];
    HMODULE m = LoadLibraryA("inetcomm.dll");
    PROC(HRESULT, HrGetLastOpenFileDirectory, (int, LPSTR));
    SetCurrentDirectoryW(dir);
    GetCurrentDirectoryW(MAX_PATH, cur);
    CHECK(!pHrGetLastOpenFileDirectory(MAX_PATH, a) && !strcmp(a, A(cur)), "HrGetLastOpenFileDirectory: %s, not %s", hex(a), hex(A(cur)));
    SetCurrentDirectoryW(L"C:\\");
    m = LoadLibraryA("atmlib.dll");
    PROC(int, ATMMakePFMA, (LPCSTR, LPCSTR, LPCSTR, int));
    put(in_dir(L"f.afm"), "StartFontMetrics 2.0\n", 21);
    int r = pATMMakePFMA(A(in_dir(L"f.afm")), A(in_dir(L"f.pfm")), NULL, 0);
    CHECK(!r && there(in_dir(L"f.pfm")), "ATMMakePFMA: %d", r);
}

static void wipe(const WCHAR *folder)
{
    WIN32_FIND_DATAW fd;
    WCHAR p[MAX_PATH * 2];
    swprintf(p, MAX_PATH * 2, L"%ls*", folder);
    HANDLE h = FindFirstFileW(p, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            BOOL d = fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
            swprintf(p, MAX_PATH * 2, d ? L"%ls%ls\\" : L"%ls%ls", folder, fd.cFileName);
            if (d) wipe(p); else DeleteFileW(p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(folder);
}

int main(int argc, char **argv)
{
    WCHAR file[64];
    UINT acp = GetACP();
    setvbuf(stdout, NULL, _IONBF, 0);   /* the child writes to it too */
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    /* 932: the second bytes are 5C 5C 5F, 936: 5C; characters for a '\' and a '_' to a program that looks at bytes */
    name = acp == 932 ? L"\u8868\u30BD\u30C0" : acp == 936 ? L"\u8AA0\u4E2D" : acp == CP_UTF8 ? L"\u00C9\u8868" : L"\u00C9\u00FC\u00DF";
    BOOL lost = FALSE;
    CHECK(WideCharToMultiByte(CP_ACP, 0, name, -1, NULL, 0, NULL, acp == CP_UTF8 ? NULL : &lost) && !lost, "the name is not in the code page %u", acp);
    swprintf(dir, MAX_PATH, L"C:\\ansi_%ls\\", name);
    wipe(dir);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW: %lu", GetLastError());
    swprintf(file, 64, L"%ls.dat", name);
    put(in_dir(file), "x", 1);

    t_search_path(); t_open_file(); t_lz();
    SetFileApisToOEM();
    t_search_path(); t_open_file(); t_lz();
    SetFileApisToANSI();
    t_lz_modes();
    t_lz_table();
    t_best_fit();
    t_devices();
    t_new_names();
    t_replace_itself();
    t_replace_refused();
    t_toolhelp();
    t_pdh_paths();
    t_msdelta();
    t_inseng_odbcbcp();
    t_gdiplus();
    t_avicap();
    t_cfgmgr32();
    t_jsproxy();
    t_npptools();
    t_rpc();
    t_rpc_client();
    t_regapi();
    t_wdscore();
    t_inetcomm_atmlib();
    wipe(dir);

    if (fails) { printf("%d checks failed (ANSI code page %u)\n", fails, acp); return 1; }
    printf("TEST_ANSI_PATHS_1440 OK (ANSI code page %u)\n", acp);
    return 0;
}
