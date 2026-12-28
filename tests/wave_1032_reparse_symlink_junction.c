/* Wave 1032: Windows-made symbolic links and junctions keep their reparse tag and kind (Go 1.27.5 os/path/filepath
 * tests, libuv). A file symlink from CreateSymbolicLinkW is REPARSE_POINT without DIRECTORY, size 0, also while its
 * target is missing; a directory symlink and a junction (FSCTL_SET_REPARSE_POINT IO_REPARSE_TAG_MOUNT_POINT, mklink /J)
 * are DIRECTORY | REPARSE_POINT, also a dangling directory symlink. FindFirstFileW reports the tag in dwReserved0,
 * FILE_FLAG_OPEN_REPARSE_POINT opens the link itself (FSCTL_GET_REPARSE_POINT: SubstituteName, PrintName, Flags, tag;
 * GetFinalPathNameByHandleW: the link's name), FSCTL_DELETE_REPARSE_POINT needs the link's own tag, DeleteFileW /
 * RemoveDirectoryW remove the link and never the target, and MoveFileW keeps a link what it is in another directory.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <shellapi.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#define TAG_SYMLINK  0xA000000Cu
#define TAG_MOUNT    0xA0000003u
#define FSCTL_SET    0x900A4
#define FSCTL_GET    0x900A8
#define FSCTL_DEL    0x900AC
#define ERR_NOT_REPARSE    4390
#define ERR_TAG_MISMATCH   4394
#define OPEN_LINK    (FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)

static WCHAR g_dir[MAX_PATH];
static void path(WCHAR *out, const WCHAR *name) { swprintf(out, MAX_PATH, L"%ls\\%ls", g_dir, name); }
static void put_file(const WCHAR *name, const char *data)
{
    WCHAR p[MAX_PATH]; path(p, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, data, (DWORD)strlen(data), &n, NULL); CloseHandle(h); }
}
static int read4(const WCHAR *name, char *out)   /* bytes read from a file, -1: no open */
{
    WCHAR p[MAX_PATH]; path(p, name);
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (h == INVALID_HANDLE_VALUE) return -1;
    ReadFile(h, out, 4, &n, NULL);
    CloseHandle(h);
    return (int)n;
}
static DWORD attrs(const WCHAR *name) { WCHAR p[MAX_PATH]; path(p, name); return GetFileAttributesW(p); }
/* FindFirstFileW of one name: its attributes, dwReserved0 and size; FALSE: not found */
static BOOL find_one(const WCHAR *name, DWORD *a, DWORD *tag, DWORD *size)
{
    WCHAR p[MAX_PATH]; path(p, name);
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(p, &fd);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    FindClose(f);
    *a = fd.dwFileAttributes; *tag = fd.dwReserved0; *size = fd.nFileSizeLow;
    return TRUE;
}
static HANDLE open_link(const WCHAR *name, DWORD access)
{
    WCHAR p[MAX_PATH]; path(p, name);
    return CreateFileW(p, access, 7, NULL, OPEN_EXISTING, OPEN_LINK, NULL);
}
/* FSCTL_GET_REPARSE_POINT: the tag, Flags (symlinks), SubstituteName and PrintName */
static BOOL get_rp(HANDLE h, DWORD *tag, DWORD *flags, WCHAR *sub, WCHAR *print)
{
    static BYTE b[16384];
    DWORD got = 0;
    if (!DeviceIoControl(h, FSCTL_GET, NULL, 0, b, sizeof b, &got, NULL)) return FALSE;
    DWORD t; USHORT len, so, sl, po, pl;
    memcpy(&t, b, 4); memcpy(&len, b + 4, 2); memcpy(&so, b + 8, 2); memcpy(&sl, b + 10, 2); memcpy(&po, b + 12, 2); memcpy(&pl, b + 14, 2);
    DWORD fixed = t == TAG_MOUNT ? 8 : 12;
    if (got != 8u + len || so + sl > len - fixed || po + pl > len - fixed || sl >= 2 * MAX_PATH || pl >= 2 * MAX_PATH) return FALSE;
    *tag = t;
    *flags = 0;
    if (t == TAG_SYMLINK) memcpy(flags, b + 16, 4);
    memcpy(sub, b + 8 + fixed + so, sl); sub[sl / 2] = 0;
    memcpy(print, b + 8 + fixed + po, pl); print[pl / 2] = 0;
    return TRUE;
}
static BOOL ends_with(const WCHAR *s, const WCHAR *tail)
{
    size_t a = wcslen(s), b = wcslen(tail);
    return a >= b && !lstrcmpiW(s + a - b, tail);
}
static DWORD build_junction(BYTE *b, const WCHAR *full)   /* a REPARSE_DATA_BUFFER as mklink /J makes it */
{
    WCHAR sub[MAX_PATH + 8]; swprintf(sub, MAX_PATH + 8, L"\\??\\%ls", full);
    USHORT sl = (USHORT)(wcslen(sub) * 2), pl = (USHORT)(wcslen(full) * 2), len = (USHORT)(8 + sl + 2 + pl + 2), z = 0, po = (USHORT)(sl + 2);
    DWORD tag = TAG_MOUNT;
    memset(b, 0, 8u + len);
    memcpy(b, &tag, 4); memcpy(b + 4, &len, 2); memcpy(b + 8, &z, 2); memcpy(b + 10, &sl, 2); memcpy(b + 12, &po, 2); memcpy(b + 14, &pl, 2);
    memcpy(b + 16, sub, sl); memcpy(b + 16 + sl + 2, full, pl);
    return 8u + len;
}

/* file symlinks: relative and absolute, live and dangling */
static void test_file_links(void)
{
    WCHAR tfull[MAX_PATH], mfull[MAX_PATH], sub[MAX_PATH], print[MAX_PATH], want[MAX_PATH + 8], fin[MAX_PATH];
    put_file(L"t_file.txt", "data");
    path(tfull, L"t_file.txt"); path(mfull, L"missing.txt");
    struct { const WCHAR *name, *target; BOOL live, relative; } c[4] = {
        { L"fl_rel", L"t_file.txt", TRUE, TRUE }, { L"fl_abs", tfull, TRUE, FALSE },
        { L"fl_rel_dang", L"missing.txt", FALSE, TRUE }, { L"fl_abs_dang", mfull, FALSE, FALSE },
    };
    for (int i = 0; i < 4; i++) {
        WCHAR p[MAX_PATH]; path(p, c[i].name);
        CHECK(CreateSymbolicLinkW(p, c[i].target, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW %ls: %lu", c[i].name, GetLastError());
        DWORD a = attrs(c[i].name), fa = 0, tag = 0, size = 1, flags = 0;
        CHECK(a != INVALID_FILE_ATTRIBUTES && (a & 0x410) == 0x400, "%ls attrs %#lx", c[i].name, a);
        WIN32_FILE_ATTRIBUTE_DATA ad;
        CHECK(GetFileAttributesExW(p, GetFileExInfoStandard, &ad) && (ad.dwFileAttributes & 0x410) == 0x400 && !ad.nFileSizeLow && !ad.nFileSizeHigh,
              "%ls GetFileAttributesEx %#lx size %lu", c[i].name, ad.dwFileAttributes, ad.nFileSizeLow);
        CHECK(find_one(c[i].name, &fa, &tag, &size) && (fa & 0x410) == 0x400 && tag == TAG_SYMLINK && !size, "%ls find %#lx tag %#lx size %lu", c[i].name, fa, tag, size);
        HANDLE h = open_link(c[i].name, FILE_READ_ATTRIBUTES);
        CHECK(h != INVALID_HANDLE_VALUE, "%ls FILE_FLAG_OPEN_REPARSE_POINT: %lu", c[i].name, GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            FILE_ATTRIBUTE_TAG_INFO ti; BY_HANDLE_FILE_INFORMATION bi;
            CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && (ti.FileAttributes & 0x410) == 0x400 && ti.ReparseTag == TAG_SYMLINK,
                  "%ls tag info %#lx %#lx", c[i].name, ti.FileAttributes, ti.ReparseTag);
            CHECK(GetFileInformationByHandle(h, &bi) && (bi.dwFileAttributes & 0x410) == 0x400, "%ls by handle %#lx", c[i].name, bi.dwFileAttributes);
            CHECK(get_rp(h, &tag, &flags, sub, print) && tag == TAG_SYMLINK, "%ls FSCTL_GET_REPARSE_POINT %lu", c[i].name, GetLastError());
            if (c[i].relative) CHECK(flags == 1 && !wcscmp(sub, c[i].target) && !wcscmp(print, c[i].target), "%ls relative: %lu %ls %ls", c[i].name, flags, sub, print);
            else {
                swprintf(want, MAX_PATH + 8, L"\\??\\%ls", c[i].target);
                CHECK(flags == 0 && !lstrcmpiW(sub, want) && !lstrcmpiW(print, c[i].target), "%ls absolute: %lu %ls %ls", c[i].name, flags, sub, print);
            }
            DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
            CHECK(fl && fl < MAX_PATH && ends_with(fin, c[i].name), "%ls final path of the link: %ls", c[i].name, fin);
            CloseHandle(h);
        }
        char d[4] = { 0 };
        if (c[i].live) {   /* followed: the target, no reparse point */
            CHECK(read4(c[i].name, d) == 4 && !memcmp(d, "data", 4), "%ls read through", c[i].name);
            h = CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
                CHECK(fl && fl < MAX_PATH && ends_with(fin, L"\\t_file.txt"), "%ls final path: %ls", c[i].name, fin);
                SetLastError(0xdeadbeef);
                CHECK(!get_rp(h, &tag, &flags, sub, print) && GetLastError() == ERR_NOT_REPARSE, "%ls followed FSCTL_GET: %lu", c[i].name, GetLastError());
                CloseHandle(h);
            } else CHECK(0, "%ls followed open: %lu", c[i].name, GetLastError());
        } else {
            SetLastError(0xdeadbeef);
            CHECK(CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "%ls dangling followed: %lu", c[i].name, GetLastError());
        }
        SetLastError(0xdeadbeef);
        CHECK(!RemoveDirectoryW(p) && GetLastError() == ERROR_DIRECTORY, "%ls RemoveDirectory: %lu", c[i].name, GetLastError());
        CHECK(DeleteFileW(p), "%ls DeleteFile: %lu", c[i].name, GetLastError());
        CHECK(attrs(c[i].name) == INVALID_FILE_ATTRIBUTES, "%ls still there", c[i].name);
        CHECK(read4(L"t_file.txt", d) == 4 && !memcmp(d, "data", 4), "%ls: the target survives", c[i].name);
    }
    CHECK(attrs(L"missing.txt") == INVALID_FILE_ATTRIBUTES, "a dangling link's target was made");
}

/* directory symlinks: relative, absolute and dangling */
static void test_dir_links(void)
{
    WCHAR tfull[MAX_PATH], sub[MAX_PATH], print[MAX_PATH], want[MAX_PATH + 8], fin[MAX_PATH], p[MAX_PATH];
    path(p, L"t_dir"); CreateDirectoryW(p, NULL);
    put_file(L"t_dir\\in.txt", "in!!");
    path(tfull, L"t_dir");
    struct { const WCHAR *name, *target; BOOL live, relative; } c[3] = {
        { L"dl_rel", L"t_dir", TRUE, TRUE }, { L"dl_abs", tfull, TRUE, FALSE }, { L"dl_dang", L"no_dir", FALSE, TRUE },
    };
    for (int i = 0; i < 3; i++) {
        path(p, c[i].name);
        CHECK(CreateSymbolicLinkW(p, c[i].target, SYMBOLIC_LINK_FLAG_DIRECTORY), "CreateSymbolicLinkW %ls: %lu", c[i].name, GetLastError());
        DWORD a = attrs(c[i].name), fa = 0, tag = 0, size = 1, flags = 0;
        CHECK((a & 0x410) == 0x410 && a != INVALID_FILE_ATTRIBUTES, "%ls attrs %#lx", c[i].name, a);
        CHECK(find_one(c[i].name, &fa, &tag, &size) && (fa & 0x410) == 0x410 && tag == TAG_SYMLINK, "%ls find %#lx tag %#lx", c[i].name, fa, tag);
        SetLastError(0xdeadbeef);   /* a directory link opens as itself only as a directory */
        CHECK(CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "%ls without BACKUP_SEMANTICS: %lu", c[i].name, GetLastError());
        HANDLE h = open_link(c[i].name, FILE_READ_ATTRIBUTES);
        CHECK(h != INVALID_HANDLE_VALUE, "%ls open as itself: %lu", c[i].name, GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            FILE_ATTRIBUTE_TAG_INFO ti;
            CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && (ti.FileAttributes & 0x410) == 0x410 && ti.ReparseTag == TAG_SYMLINK,
                  "%ls tag info %#lx %#lx", c[i].name, ti.FileAttributes, ti.ReparseTag);
            CHECK(get_rp(h, &tag, &flags, sub, print) && tag == TAG_SYMLINK, "%ls FSCTL_GET_REPARSE_POINT %lu", c[i].name, GetLastError());
            if (c[i].relative) CHECK(flags == 1 && !wcscmp(sub, c[i].target) && !wcscmp(print, c[i].target), "%ls relative: %ls %ls", c[i].name, sub, print);
            else {
                swprintf(want, MAX_PATH + 8, L"\\??\\%ls", c[i].target);
                CHECK(flags == 0 && !lstrcmpiW(sub, want) && !lstrcmpiW(print, c[i].target), "%ls absolute: %ls %ls", c[i].name, sub, print);
            }
            DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
            CHECK(fl && fl < MAX_PATH && ends_with(fin, c[i].name), "%ls final path of the link: %ls", c[i].name, fin);
            CloseHandle(h);
        }
        if (c[i].live) {
            h = CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
                CHECK(fl && fl < MAX_PATH && ends_with(fin, L"\\t_dir"), "%ls final path: %ls", c[i].name, fin);
                CloseHandle(h);
            } else CHECK(0, "%ls followed open: %lu", c[i].name, GetLastError());
        }
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileW(p) && GetLastError() == ERROR_ACCESS_DENIED, "%ls DeleteFile: %lu", c[i].name, GetLastError());
        CHECK(RemoveDirectoryW(p), "%ls RemoveDirectory: %lu", c[i].name, GetLastError());
        char d[4] = { 0 };
        CHECK(attrs(c[i].name) == INVALID_FILE_ATTRIBUTES && read4(L"t_dir\\in.txt", d) == 4 && !memcmp(d, "in!!", 4), "%ls: link gone, target kept", c[i].name);
    }
}

/* junctions: FSCTL_SET/GET/DELETE_REPARSE_POINT, RemoveDirectory, mklink /J */
static DWORD run_cmd(const WCHAR *args)
{
    WCHAR cmd[1024], sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf(cmd, 1024, L"\"%ls\\cmd.exe\" /c %ls", sys, args);
    STARTUPINFOW si = { 0 }; si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) return 0xFFFFFFFF;
    DWORD code = 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static void test_junction(void)
{
    WCHAR tfull[MAX_PATH], sub[MAX_PATH], print[MAX_PATH], want[MAX_PATH + 8], fin[MAX_PATH], p[MAX_PATH];
    static BYTE b[2048];
    path(tfull, L"t_dir");
    path(p, L"jn"); CHECK(CreateDirectoryW(p, NULL), "CreateDirectory jn %lu", GetLastError());
    HANDLE h = open_link(L"jn", GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE, "open jn %lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD len = build_junction(b, tfull), got, tag = 0, flags = 0, fa = 0, size = 0;
    CHECK(DeviceIoControl(h, FSCTL_SET, b, len, NULL, 0, &got, NULL), "FSCTL_SET_REPARSE_POINT %lu", GetLastError());
    FILE_ATTRIBUTE_TAG_INFO ti;
    CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && (ti.FileAttributes & 0x410) == 0x410 && ti.ReparseTag == TAG_MOUNT,
          "junction tag info %#lx %#lx", ti.FileAttributes, ti.ReparseTag);
    CloseHandle(h);
    DWORD a = attrs(L"jn");
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & 0x410) == 0x410, "junction attrs %#lx", a);
    CHECK(find_one(L"jn", &fa, &tag, &size) && (fa & 0x410) == 0x410 && tag == TAG_MOUNT, "junction find %#lx tag %#lx", fa, tag);
    CHECK(attrs(L"jn\\in.txt") != INVALID_FILE_ATTRIBUTES, "a file through the junction %lu", GetLastError());
    h = open_link(L"jn", GENERIC_WRITE | FILE_READ_ATTRIBUTES);
    CHECK(h != INVALID_HANDLE_VALUE, "reopen jn %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        swprintf(want, MAX_PATH + 8, L"\\??\\%ls", tfull);
        CHECK(get_rp(h, &tag, &flags, sub, print) && tag == TAG_MOUNT && !lstrcmpiW(sub, want) && !lstrcmpiW(print, tfull),
              "junction FSCTL_GET: %#lx %ls %ls (%lu)", tag, sub, print, GetLastError());
        DWORD fl = GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0);
        CHECK(fl && fl < MAX_PATH && ends_with(fin, L"\\jn"), "junction final path of the link: %ls", fin);
        BYTE del[8] = { 0 }; DWORD t = TAG_SYMLINK;
        memcpy(del, &t, 4);
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_DEL, del, 8, NULL, 0, &got, NULL) && GetLastError() == ERR_TAG_MISMATCH, "delete with the symlink tag: %lu", GetLastError());
        t = TAG_MOUNT; memcpy(del, &t, 4);
        CHECK(DeviceIoControl(h, FSCTL_DEL, del, 8, NULL, 0, &got, NULL), "FSCTL_DELETE_REPARSE_POINT %lu", GetLastError());
        CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && (ti.FileAttributes & 0x410) == 0x10 && !ti.ReparseTag,
              "after delete: %#lx %#lx", ti.FileAttributes, ti.ReparseTag);
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_DEL, del, 8, NULL, 0, &got, NULL) && GetLastError() == ERR_NOT_REPARSE, "delete twice: %lu", GetLastError());
        CloseHandle(h);
    }
    char d[4] = { 0 };
    CHECK((attrs(L"jn") & 0x410) == 0x10 && attrs(L"jn\\in.txt") == INVALID_FILE_ATTRIBUTES, "junction now an empty directory");
    CHECK(read4(L"t_dir\\in.txt", d) == 4, "the junction's target survives its delete");
    /* set again, then RemoveDirectory removes the junction only */
    h = open_link(L"jn", GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_SET, b, len, NULL, 0, &got, NULL), "junction again %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    SetLastError(0xdeadbeef);
    CHECK(!DeleteFileW(p) && GetLastError() == ERROR_ACCESS_DENIED, "DeleteFile junction: %lu", GetLastError());
    CHECK(RemoveDirectoryW(p), "RemoveDirectory junction %lu", GetLastError());
    CHECK(attrs(L"jn") == INVALID_FILE_ATTRIBUTES && read4(L"t_dir\\in.txt", d) == 4, "junction gone, target kept");
    /* mklink /J makes a junction too (tag IO_REPARSE_TAG_MOUNT_POINT) */
    DWORD code = run_cmd(L"mklink /J mk_jn t_dir");
    CHECK(code == 0, "mklink /J -> %lu", code);
    CHECK(find_one(L"mk_jn", &fa, &tag, &size) && (fa & 0x410) == 0x410 && tag == TAG_MOUNT, "mklink /J find %#lx tag %#lx", fa, tag);
    path(p, L"mk_jn");
    CHECK(RemoveDirectoryW(p) && read4(L"t_dir\\in.txt", d) == 4, "mklink /J junction removed, target kept %lu", GetLastError());
}

/* a rename keeps a Windows-made link what it is, also into another directory */
static void test_move(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH];
    path(p, L"mv_sub"); CreateDirectoryW(p, NULL);
    path(p, L"mv_lnk");
    CHECK(CreateSymbolicLinkW(p, L"t_file.txt", 0), "CreateSymbolicLinkW mv_lnk %lu", GetLastError());
    path(q, L"mv_sub\\moved");
    CHECK(MoveFileW(p, q), "MoveFile %lu", GetLastError());
    DWORD fa = 0, tag = 0, size = 1;
    CHECK(find_one(L"mv_sub\\moved", &fa, &tag, &size) && (fa & 0x410) == 0x400 && tag == TAG_SYMLINK && !size, "moved link %#lx tag %#lx", fa, tag);
    path(p, L"mv_sub\\renamed");
    CHECK(MoveFileW(q, p), "MoveFile in one directory %lu", GetLastError());
    CHECK((attrs(L"mv_sub\\renamed") & 0x410) == 0x400, "renamed link %#lx", attrs(L"mv_sub\\renamed"));
    CHECK(DeleteFileW(p), "delete moved link %lu", GetLastError());
    path(p, L"mv_sub"); RemoveDirectoryW(p);
}

/* a junction made in g_dir (name) to full; FALSE: not made */
static BOOL make_junction(const WCHAR *name, const WCHAR *full)
{
    static BYTE b[2048];
    WCHAR p[MAX_PATH]; path(p, name);
    if (!CreateDirectoryW(p, NULL)) return FALSE;
    HANDLE h = open_link(name, GENERIC_WRITE);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD got, len = build_junction(b, full);
    BOOL ok = DeviceIoControl(h, FSCTL_SET, b, len, NULL, 0, &got, NULL);
    CloseHandle(h);
    return ok;
}
/* the tag by handle (FileAttributeTagInfo) and FSCTL_GET_REPARSE_POINT of a junction to tfull */
static void check_junction_handle(HANDLE h, const WCHAR *tfull, const char *what)
{
    WCHAR sub[MAX_PATH], print[MAX_PATH], want[MAX_PATH + 8];
    FILE_ATTRIBUTE_TAG_INFO ti = { 0 };
    DWORD tag = 0, flags = 0;
    CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti) && (ti.FileAttributes & 0x410) == 0x410 && ti.ReparseTag == TAG_MOUNT,
          "%s: tag info %#lx %#lx", what, ti.FileAttributes, ti.ReparseTag);
    swprintf(want, MAX_PATH + 8, L"\\??\\%ls", tfull);
    CHECK(get_rp(h, &tag, &flags, sub, print) && tag == TAG_MOUNT && !lstrcmpiW(sub, want) && !lstrcmpiW(print, tfull),
          "%s: FSCTL_GET %#lx %ls %ls (%lu)", what, tag, sub, print, GetLastError());
}
/* an open link handle, a re-set reparse point, SHFileOperation and mklink /J \\?\ (review of the mark work) */
static void test_link_handles(void)
{
    WCHAR tfull[MAX_PATH], p[MAX_PATH], q[MAX_PATH], args[MAX_PATH + 64];
    static BYTE b[2048];
    DWORD got, fa = 0, tag = 0, size = 0;
    char d[4];
    path(tfull, L"t_dir");
    /* a file symlink opened as itself has no data: size 0, never its target path's length */
    path(p, L"sz_lnk"); path(q, L"t_file.txt");
    CHECK(CreateSymbolicLinkW(p, q, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW sz_lnk %lu", GetLastError());
    HANDLE h = open_link(L"sz_lnk", FILE_READ_ATTRIBUTES);
    CHECK(h != INVALID_HANDLE_VALUE, "open sz_lnk %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz; sz.QuadPart = -1;
        DWORD hi = 0xdeadbeef;
        CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 0, "GetFileSizeEx of the link %lld (%lu)", (long long)sz.QuadPart, GetLastError());
        CHECK(GetFileSize(h, &hi) == 0 && hi == 0, "GetFileSize of the link %lu", hi);
        CloseHandle(h);
    }
    CHECK(DeleteFileW(p), "delete sz_lnk %lu", GetLastError());
    /* an open junction renamed by path (in its directory, then into another one) is still a junction by handle */
    CHECK(make_junction(L"rn_jn", tfull), "junction rn_jn %lu", GetLastError());
    path(q, L"rn_sub"); CHECK(CreateDirectoryW(q, NULL), "rn_sub %lu", GetLastError());
    h = open_link(L"rn_jn", GENERIC_WRITE | FILE_READ_ATTRIBUTES);
    CHECK(h != INVALID_HANDLE_VALUE, "open rn_jn %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        check_junction_handle(h, tfull, "rn_jn");
        path(p, L"rn_jn"); path(q, L"rn_jn2");
        CHECK(MoveFileW(p, q), "MoveFile rn_jn -> rn_jn2 %lu", GetLastError());
        check_junction_handle(h, tfull, "renamed in its directory");
        path(p, L"rn_sub\\rn_jn3");
        CHECK(MoveFileW(q, p), "MoveFile rn_jn2 -> rn_sub %lu", GetLastError());
        check_junction_handle(h, tfull, "moved to another directory");
        BYTE del[8] = { 0 }; DWORD t = TAG_MOUNT;   /* the handle acts on the link's name now */
        memcpy(del, &t, 4);
        CHECK(DeviceIoControl(h, FSCTL_DEL, del, 8, NULL, 0, &got, NULL), "FSCTL_DELETE after the moves %lu", GetLastError());
        CloseHandle(h);
        CHECK((attrs(L"rn_sub\\rn_jn3") & 0x410) == 0x10 && read4(L"t_dir\\in.txt", d) == 4, "moved junction deleted, target kept");
        RemoveDirectoryW(p);
    }
    path(q, L"rn_sub"); CHECK(RemoveDirectoryW(q), "rn_sub left with something %lu", GetLastError());
    /* FSCTL_SET_REPARSE_POINT on a junction: another tag is a mismatch, its own tag replaces the data */
    CHECK(make_junction(L"mm_jn", tfull), "junction mm_jn %lu", GetLastError());
    h = open_link(L"mm_jn", GENERIC_WRITE | FILE_READ_ATTRIBUTES);
    CHECK(h != INVALID_HANDLE_VALUE, "open mm_jn %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        static const WCHAR rel[] = L"t_dir";   /* a relative symlink: PrintName, SubstituteName, Flags 1 */
        USHORT n = (USHORT)(sizeof rel - 2), len = (USHORT)(12 + 2 * n), z = 0;
        DWORD stag = TAG_SYMLINK, one = 1;
        memset(b, 0, sizeof b);
        memcpy(b, &stag, 4); memcpy(b + 4, &len, 2); memcpy(b + 8, &z, 2); memcpy(b + 10, &n, 2); memcpy(b + 12, &n, 2); memcpy(b + 14, &n, 2);
        memcpy(b + 16, &one, 4); memcpy(b + 20, rel, n); memcpy(b + 20 + n, rel, n);
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_SET, b, 8u + len, NULL, 0, &got, NULL) && GetLastError() == ERR_TAG_MISMATCH, "symlink data on a junction: %lu", GetLastError());
        check_junction_handle(h, tfull, "after the mismatch");
        DWORD jl = build_junction(b, tfull);
        CHECK(DeviceIoControl(h, FSCTL_SET, b, jl, NULL, 0, &got, NULL), "junction data again %lu", GetLastError());
        check_junction_handle(h, tfull, "junction data again");
        CloseHandle(h);
    }
    path(p, L"mm_jn"); CHECK(RemoveDirectoryW(p), "RemoveDirectory mm_jn %lu", GetLastError());
    /* SHFileOperation(FO_DELETE) removes a dangling directory symlink and a dangling junction */
    path(p, L"gone_dir"); CHECK(CreateDirectoryW(p, NULL), "gone_dir %lu", GetLastError());
    CHECK(make_junction(L"dg_jn", p), "junction dg_jn %lu", GetLastError());
    CHECK(RemoveDirectoryW(p), "RemoveDirectory gone_dir %lu", GetLastError());
    path(p, L"dg_sym");
    CHECK(CreateSymbolicLinkW(p, L"no_such_dir", SYMBOLIC_LINK_FLAG_DIRECTORY), "CreateSymbolicLinkW dg_sym %lu", GetLastError());
    const WCHAR *dg[] = { L"dg_sym", L"dg_jn" };
    for (int i = 0; i < 2; i++) {
        WCHAR from[MAX_PATH + 1] = { 0 };
        path(from, dg[i]);
        CHECK((attrs(dg[i]) & 0x410) == 0x410, "%ls dangling attrs %#lx", dg[i], attrs(dg[i]));
        SHFILEOPSTRUCTW op = { 0 };
        op.wFunc = FO_DELETE; op.pFrom = from; op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
        int r = SHFileOperationW(&op);
        CHECK(r == 0 && !op.fAnyOperationsAborted && attrs(dg[i]) == INVALID_FILE_ATTRIBUTES, "SHFileOperation FO_DELETE %ls: %d", dg[i], r);
        if (attrs(dg[i]) != INVALID_FILE_ATTRIBUTES) RemoveDirectoryW(from);
    }
    /* mklink /J with a \\?\ target: SubstituteName \??\C:\..., never \??\\\?\C:\... */
    swprintf(args, MAX_PATH + 64, L"mklink /J mk_jn2 \"\\\\?\\%ls\"", tfull);
    DWORD code = run_cmd(args);
    CHECK(code == 0, "mklink /J \\\\?\\ -> %lu", code);
    CHECK(find_one(L"mk_jn2", &fa, &tag, &size) && (fa & 0x410) == 0x410 && tag == TAG_MOUNT, "mklink /J \\\\?\\ find %#lx tag %#lx", fa, tag);
    h = open_link(L"mk_jn2", FILE_READ_ATTRIBUTES);
    CHECK(h != INVALID_HANDLE_VALUE, "open mk_jn2 %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) { check_junction_handle(h, tfull, "mklink /J \\\\?\\"); CloseHandle(h); }
    CHECK(attrs(L"mk_jn2\\in.txt") != INVALID_FILE_ATTRIBUTES, "a file through the \\\\?\\ junction %lu", GetLastError());
    path(p, L"mk_jn2");
    CHECK(RemoveDirectoryW(p) && read4(L"t_dir\\in.txt", d) == 4, "mklink /J \\\\?\\ junction removed, target kept %lu", GetLastError());
}

/* misuse: bad arguments and buffers fail with Windows' errors */
static void test_misuse(void)
{
    WCHAR p[MAX_PATH]; path(p, L"bad");
    SetLastError(0xdeadbeef);
    CHECK(!CreateSymbolicLinkW(p, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL target: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    /* Win11 26100 ignores unknown high flag bits in CreateSymbolicLinkW (S131-WO-10, db4044398). */
    CHECK(CreateSymbolicLinkW(p, L"t_file.txt", 4) && GetLastError() == 0 && (attrs(L"bad") & 0x410) == 0x400, "unknown flag bit 4: %lu attrs %#lx", GetLastError(), attrs(L"bad"));
    CHECK(DeleteFileW(p), "delete bad (flag 4) %lu", GetLastError());
    CHECK(CreateSymbolicLinkW(p, L"t_file.txt", 0), "bad %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!CreateSymbolicLinkW(p, L"t_file.txt", 0) && GetLastError() == ERROR_ALREADY_EXISTS, "twice: %lu", GetLastError());
    HANDLE h = open_link(L"bad", FILE_READ_ATTRIBUTES);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD got = 0; BYTE small[28];
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_GET, NULL, 0, NULL, 0, &got, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER, "no buffer: %lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_GET, NULL, 0, small, 7, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "7 bytes: %lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_GET, NULL, 0, small, 8, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "8 bytes: %lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_GET, NULL, 0, small, 27, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "27 bytes: %lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, FSCTL_GET, NULL, 0, small, 28, &got, NULL) && GetLastError() == ERROR_MORE_DATA && got == 28, "28 bytes: %lu %lu", GetLastError(), got);
        CloseHandle(h);
    } else CHECK(0, "open bad %lu", GetLastError());
    CHECK(DeleteFileW(p), "delete bad %lu", GetLastError());
    h = open_link(L"t_file.txt", FILE_READ_ATTRIBUTES);   /* a plain file opened with FILE_FLAG_OPEN_REPARSE_POINT: no reparse point */
    if (h != INVALID_HANDLE_VALUE) {
        WCHAR s[MAX_PATH], pr[MAX_PATH]; DWORD tag, flags;
        SetLastError(0xdeadbeef);
        CHECK(!get_rp(h, &tag, &flags, s, pr) && GetLastError() == ERR_NOT_REPARSE, "plain file FSCTL_GET: %lu", GetLastError());
        CloseHandle(h);
    } else CHECK(0, "open t_file %lu", GetLastError());
}

int main(void)
{
    WCHAR tmp[MAX_PATH], p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(g_dir, MAX_PATH, L"%lstt_wave1032_%lu", tmp, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) { printf("FAIL: CreateDirectory %lu\n", GetLastError()); return 1; }
    test_file_links();
    test_dir_links();
    test_junction();
    test_move();
    test_link_handles();
    test_misuse();
    path(p, L"t_dir\\in.txt"); DeleteFileW(p);
    path(p, L"t_dir"); RemoveDirectoryW(p);
    path(p, L"t_file.txt"); DeleteFileW(p);
    CHECK(RemoveDirectoryW(g_dir), "the test directory is left with something in it: %lu", GetLastError());
    if (g_fail) { printf("WAVE_1032 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1032 OK\n");
    return 0;
}
