/*
 * An error in the middle of a folder listing or of a list of attributes is no end of it (batch LISTS). Started by lists.sh: PART FOLDER [MORE].
 * Recorded on Windows 11 26100, x64 = x86: sweep337 shell.* (a folder in the tree that may not be listed: 78h and nothing is copied or deleted, a move
 * goes through), sweep350 (RUN23-ANSWERS.md FU) and sweep349 (FT): rows_350, rows_349, with the name and the text of each row. The errors of a disk or a server cannot be recorded; their codes are the documented ones of the Linux error.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <ras.h>
#include <msi.h>
#include <msiquery.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
static const char *D;

static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", dir, leaf);
    return r;
}
static const char *at(const char *leaf) { return in(D, leaf); }
static const WCHAR *w(const char *s)
{
    static WCHAR b[8][MAX_PATH]; static int i;
    WCHAR *r = b[i++ & 7];
    memset(r, 0, sizeof b[0]);   /* (SHFileOperation wants two NULs) */
    MultiByteToWideChar(CP_ACP, 0, s, -1, r, MAX_PATH - 1);
    return r;
}

/* ---- SCRO-19 */
static DWORD first(const char *dir, const char *mask)
{
    WIN32_FIND_DATAW fw; WIN32_FIND_DATAA fa; DWORD e, a;
    SetLastError(0);
    HANDLE h = FindFirstFileW(w(in(dir, mask)), &fw);
    e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (!e) FindClose(h);
    SetLastError(0);
    h = FindFirstFileA(in(dir, mask), &fa);
    a = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (!a) FindClose(h);
    CHECK(a == e, "%s %s: A %lu, W %lu", dir, mask, a, e);
    return e;
}
static DWORD end_of(const char *dir)
{
    WIN32_FIND_DATAW fw; WIN32_FIND_DATAA fa;
    HANDLE h = FindFirstFileW(w(in(dir, "*")), &fw);
    CHECK(h != INVALID_HANDLE_VALUE, "%s: %lu", dir, GLE);
    while (FindNextFileW(h, &fw)) {}
    DWORD e = GetLastError();
    CHECK(!FindNextFileW(h, &fw) && GetLastError() == e, "asked again: %lu, before %lu", GLE, e);
    FindClose(h);
    h = FindFirstFileA(in(dir, "*"), &fa);
    while (FindNextFileA(h, &fa)) {}
    CHECK(GetLastError() == e, "%s: A %lu, W %lu", dir, GLE, e);
    FindClose(h);
    return e;
}
static void find(void)
{
    DWORD e;
    CHECK((e = end_of(at("whole"))) == ERROR_NO_MORE_FILES, "%lu", e);
    CHECK((e = first(at("whole"), "none*")) == ERROR_FILE_NOT_FOUND, "%lu", e);
    CHECK((e = first(at("missing"), "*")) == ERROR_PATH_NOT_FOUND, "%lu", e);
    CHECK((e = end_of(at("broken"))) == ERROR_IO_DEVICE, "%lu", e);
    CHECK((e = first(at("broken"), "none*")) == ERROR_IO_DEVICE, "%lu", e);
    CHECK((e = first(at("closed"), "*")) == ERROR_ACCESS_DENIED, "%lu", e);
    CHECK((e = end_of(at("tt_eintr"))) == ERROR_NO_MORE_FILES, "a signal while the folder is read: %lu", e);
}

/* ---- SIB4-4 */
typedef NTSTATUS (WINAPI *qdf_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
static qdf_t qdf;
static BYTE nb[4096];
static NTSTATUS query(HANDLE h, const WCHAR *mask, BOOLEAN restart)
{
    IO_STATUS_BLOCK io; UNICODE_STRING m = { 0 };
    if (mask) { m.Length = (USHORT)(lstrlenW(mask) * 2); m.MaximumLength = m.Length + 2; m.Buffer = (WCHAR *)mask; }
    return qdf(h, NULL, NULL, NULL, &io, nb, sizeof nb, 2 /* FileFullDirectoryInformation */, FALSE, mask ? &m : NULL, restart);
}
static HANDLE dir(const char *leaf)
{
    HANDLE h = CreateFileA(at(leaf), FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s: %lu", leaf, GLE);
    return h;
}
/* a folder removed while its handle is open */
static const struct { const char *key, *text; } rows_349[] = {
    { "folder_removed_before_the_first_call.class_1", "removed=1: 00000000(. ..) 80000006 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
    { "folder_removed_before_the_first_call.class_12_one_at_a_time", "removed=1: 00000000(.) 00000000(..) 80000006 80000006 80000006 80000006 80000006; restart: 00000000(.) 00000000(..)" },
    { "folder_removed_before_the_first_call.class_12_with_a_mask", "removed=1: 00000000(. ..) 80000006 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
    { "folder_removed_after_the_first_call.class_1", " 00000000(. ..) {removed=1} 80000006 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
    { "folder_removed_after_the_first_call.class_12_one_at_a_time", " 00000000(.) {removed=1} 00000000(..) 80000006 80000006 80000006 80000006 80000006; restart: 00000000(.) 00000000(..)" },
    { "folder_removed_after_the_first_call.class_12_with_a_mask", " 00000000(. ..) {removed=1} 80000006 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
    { "folder_removed_after_the_last_name.class_1", " 00000000(. ..) 80000006 {removed=1} 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
    { "folder_removed_after_the_last_name.class_12_one_at_a_time", " 00000000(.) 00000000(..) 80000006 {removed=1} 80000006 80000006 80000006 80000006; restart: 00000000(.) 00000000(..)" },
    { "folder_removed_after_the_last_name.class_12_with_a_mask", " 00000000(. ..) 80000006 {removed=1} 80000006 80000006 80000006; restart: 00000000(. ..) 80000006" },
};
static char g_t[2000];
#define SAY(...) snprintf(g_t + strlen(g_t), sizeof g_t - strlen(g_t), __VA_ARGS__)
static void say_query(HANDLE h, int cls, BOOLEAN one, const WCHAR *mask, BOOLEAN restart)
{
    IO_STATUS_BLOCK io; UNICODE_STRING m = { 2, 4, (WCHAR *)mask };
    NTSTATUS s = qdf(h, NULL, NULL, NULL, &io, nb, sizeof nb, cls, one, mask ? &m : NULL, restart);
    SAY(" %08lX", (ULONG)s);
    if (s) return;
    const char *sep = "(";
    for (BYTE *e = nb;; e += *(ULONG *)e) {
        SAY("%s%.*ls", sep, (int)(*(ULONG *)(e + (cls == 12 ? 8 : 60)) / 2), (WCHAR *)(e + (cls == 12 ? 12 : 64)));
        if (cls == 1) CHECK(*(ULONG *)(e + 56) & FILE_ATTRIBUTE_DIRECTORY, "%lX", *(ULONG *)(e + 56));
        sep = " ";
        if (!*(ULONG *)e) break;
    }
    SAY(")");
}
static void removed(void)
{
    for (int i = 0; i < 9; i++) {
        const int when = i / 3, how = i % 3, cls = how ? 12 : 1; const BOOLEAN one = how == 1; const WCHAR *mask = how == 2 ? L"*" : NULL;
        char leaf[20]; snprintf(leaf, sizeof leaf, "gone%d", i);
        CreateDirectoryA(at(leaf), NULL);
        HANDLE h = dir(leaf);
        g_t[0] = 0;
        if (when == 0) SAY("removed=%d:", RemoveDirectoryA(at(leaf)));
        for (int j = 0; j < (one ? 7 : 5); j++) {
            say_query(h, cls, one, mask, FALSE);
            if ((when == 1 && j == 0) || (when == 2 && j == (one ? 2 : 1))) SAY(" {removed=%d}", RemoveDirectoryA(at(leaf)));
        }
        SAY("; restart:"); say_query(h, cls, one, mask, TRUE); say_query(h, cls, one, NULL, FALSE);
        CloseHandle(h);
        CHECK(!strcmp(g_t, rows_349[i].text), "%s\n  Windows:%s\n  here:   %s", rows_349[i].key, rows_349[i].text, g_t);
    }
}
static int count(HANDLE h, int cls)
{
    int n = 0;
    for (;;) {
        g_t[0] = 0; say_query(h, cls, TRUE, NULL, FALSE);
        if (strncmp(g_t, " 00000000", 9)) { CHECK(!strcmp(g_t, " 80000006"), "%s", g_t); return n; }
        n++;
    }
}

static void nt(void)
{
    static const struct { const char *leaf; ULONG st; } x[] = { { "whole", 0x80000006 }, { "broken", 0xC0000185 }, { "tt_emfile", 0xC000011F }, { "tt_eacces", 0xC0000022 } };
    NTSTATUS s;
    for (int i = 0; i < 4; i++) for (int again = 0; again < 2; again++) {
        HANDLE h = dir(x[i].leaf);
        if (again) query(h, NULL, FALSE);
        for (s = query(h, NULL, (BOOLEAN)again); !s; ) s = query(h, NULL, FALSE);
        CHECK((ULONG)s == x[i].st, "%s: %08lX", x[i].leaf, (ULONG)s);
        s = query(h, NULL, FALSE);
        CHECK((ULONG)s == x[i].st, "%s, asked again: %08lX", x[i].leaf, (ULONG)s);
        CloseHandle(h);
    }
    HANDLE h = dir("whole");
    CHECK((ULONG)(s = query(h, L"none*", FALSE)) == 0xC000000F, "%08lX", (ULONG)s);
    CloseHandle(h); h = dir("broken");
    CHECK((ULONG)(s = query(h, L"none*", FALSE)) == 0xC0000185, "%08lX", (ULONG)s);
    CloseHandle(h);
    removed();
    /* the handle of a deleted file is no empty folder (as main; Windows not asked) */
    h = CreateFileA(at("gone.txt"), GENERIC_READ | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && DeleteFileA(at("gone.txt")), "%lu", GLE);
    s = query(h, NULL, FALSE); CHECK((ULONG)s == 0xC0000103, "%08lX", (ULONG)s);
    CloseHandle(h);
    /* a signal while the folder is read: every name is there */
    h = dir("tt_eintr");
    int n = count(h, 12); CHECK(n == 5, "%d names", n);
    CloseHandle(h);
}

/* ---- SIB4-3 */
static int op(UINT func, const char *from, const char *to)
{
    SHFILEOPSTRUCTW o = { 0 };
    o.wFunc = func; o.pFrom = w(from); o.pTo = to ? w(to) : NULL; o.fFlags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION;
    return SHFileOperationW(&o);
}
static const char *tree(const char *d)
{
    static const char *const nm[] = { "a.txt", "b.txt", "m", "m\\in.txt", "y.txt", "z", "z\\in.txt" };
    static char r[2][200]; static int k;
    char *s = r[k++ & 1]; s[0] = 0;
    for (int i = 0; i < 7; i++) if (GetFileAttributesA(in(d, nm[i])) != INVALID_FILE_ATTRIBUTES) { strcat(s, " "); strcat(s, nm[i]); }
    return s;
}
#define ALL " a.txt b.txt m m\\in.txt y.txt z z\\in.txt"
static void plant(const char *d)
{
    static const char *const nm[] = { "a.txt", "b.txt", "m\\in.txt", "y.txt", "z\\in.txt" };
    CreateDirectoryA(d, NULL); CreateDirectoryA(in(d, "m"), NULL); CreateDirectoryA(in(d, "z"), NULL);
    for (int i = 0; i < 5; i++) CloseHandle(CreateFileA(in(d, nm[i]), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CHECK(!strcmp(tree(d), ALL), "%s", tree(d));
}
static void acl(const char *f, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, 1, &sd, NULL) && SetFileSecurityA(f, DACL_SECURITY_INFORMATION, sd), "%lu", GLE);
    LocalFree(sd);
}
static HRESULT ifo(int move, const char *from, const char *to, BOOL *aborted)
{
    IFileOperation *fo = NULL; IShellItem *a = NULL, *b = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOperation, (void **)&fo);
    if (SUCCEEDED(hr)) hr = IFileOperation_SetOperationFlags(fo, FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION);
    if (SUCCEEDED(hr)) hr = SHCreateItemFromParsingName(w(from), NULL, &IID_IShellItem, (void **)&a);
    if (SUCCEEDED(hr)) hr = SHCreateItemFromParsingName(w(to), NULL, &IID_IShellItem, (void **)&b);
    if (SUCCEEDED(hr)) hr = move == 2 ? IFileOperation_DeleteItem(fo, a, NULL) : move ? IFileOperation_MoveItem(fo, a, b, NULL, NULL) : IFileOperation_CopyItem(fo, a, b, NULL, NULL);
    CHECK(hr == S_OK, "%08lX", hr);
    hr = IFileOperation_PerformOperations(fo);
    *aborted = FALSE;
    IFileOperation_GetAnyOperationsAborted(fo, aborted);
    if (a) IShellItem_Release(a);
    if (b) IShellItem_Release(b);
    IFileOperation_Release(fo);
    return hr;
}
static void shell(const char *other)
{
    int r; char src[MAX_PATH], dst[MAX_PATH]; BOOL ab; HRESULT hr;
    /* the recorded rows: a folder whose descriptor denies the listing, then one that denies everything */
    for (int k = 0; k < 2; k++) {
        const char *no = k ? "D:P(D;;0x1F01FF;;;WD)" : "D:P(D;;0x1;;;WD)(A;;FA;;;WD)", *yes = "D:P(A;OICI;FA;;;WD)";
        snprintf(src, sizeof src, "%s", at(k ? "s1" : "s0")); snprintf(dst, sizeof dst, "%s", at(k ? "d1" : "d0"));
        plant(src);
        acl(in(src, "m"), no);
        r = op(FO_COPY, src, dst); CHECK(r == 0x78 && !*tree(dst), "%X, target:%s", r, tree(dst));
        CreateDirectoryA(dst, NULL);
        r = op(FO_COPY, in(src, "*"), dst); CHECK(r == 0x78 && !*tree(dst), "%X, target:%s", r, tree(dst));
        r = op(FO_DELETE, src, NULL);
        acl(in(src, "m"), yes);
        CHECK(r == 0x78 && !strcmp(tree(src), ALL), "%X, left:%s", r, tree(src));
        RemoveDirectoryA(dst);
        acl(in(src, "m"), no);
        r = op(FO_MOVE, src, dst);
        acl(in(dst, "m"), yes);
        CHECK(!r && !strcmp(tree(dst), ALL) && !*tree(src), "%X, target:%s", r, tree(dst));
        r = op(FO_COPY, dst, src); CHECK(!r && !strcmp(tree(src), ALL), "nothing wrong: %X, target:%s", r, tree(src));
        r = op(FO_DELETE, dst, NULL); CHECK(!r && !*tree(dst), "nothing wrong: %X, left:%s", r, tree(dst));
    }
    /* lists.sh: one the host lets nobody list */
    r = op(FO_COPY, at("closed_tree"), at("c1")); CHECK(r == 0x78 && !*tree(at("c1")), "%X, target:%s", r, tree(at("c1")));
    r = op(FO_DELETE, at("closed_tree"), NULL); CHECK(r == 0x78 && GetFileAttributesA(at("closed_tree\\a.txt")) != INVALID_FILE_ATTRIBUTES, "%X", r);
    r = op(FO_MOVE, at("closed_tree"), in(other, "c2")); CHECK(r && GetFileAttributesA(at("closed_tree\\m")) != INVALID_FILE_ATTRIBUTES, "%X", r);
    r = op(FO_MOVE, at("closed_empty"), in(other, "c3")); CHECK(r == 0x78 && GetFileAttributesA(at("closed_empty\\m")) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(in(other, "c3")) == INVALID_FILE_ATTRIBUTES, "op.MOVE.other_drive.only_a_denied_empty_subfolder: %X", r);
    CreateDirectoryA(at("c4"), NULL); r = op(FO_COPY, at("closed\\*"), at("c4")); CHECK(r == 5, "op.COPY.star.top_folder_denied_and_empty: %X", r);
    /* the same folder read-only, moved into one that is there: nothing stays (main cleared the attribute as well) */
    CreateDirectoryA(at("ro_to"), NULL); CreateDirectoryA(at("ro_to\\closed_ro"), NULL);
    CHECK(SetFileAttributesA(at("closed_ro"), FILE_ATTRIBUTE_READONLY), "%lu", GLE);
    r = op(FO_MOVE, at("closed_ro"), at("ro_to")); CHECK(!r && GetFileAttributesA(at("closed_ro")) == INVALID_FILE_ATTRIBUTES, "%X", r);
    /* a listing that breaks off */
    r = op(FO_COPY, at("broken_tree"), at("b1")); CHECK(r == ERROR_IO_DEVICE && GetFileAttributesA(at("b1")) == INVALID_FILE_ATTRIBUTES, "%X", r);
    CreateDirectoryA(at("b2"), NULL);
    r = op(FO_COPY, at("broken\\*"), at("b2")); CHECK(r == ERROR_IO_DEVICE, "%X", r);
    r = op(FO_COPY, at("whole\\none*"), at("b2")); CHECK(!r, "a mask without a match: %X", r);
    r = op(FO_COPY, at("loop\\*"), at("b2")); CHECK(!r, "a link that leads to itself: %X", r);
    r = op(FO_DELETE, at("broken_tree"), NULL); CHECK(r == ERROR_IO_DEVICE && GetFileAttributesA(at("broken_tree\\first.txt")) != INVALID_FILE_ATTRIBUTES, "%X", r);
    CoInitialize(NULL);
    hr = ifo(0, at("closed_tree"), at("b2"), &ab); CHECK(hr == S_OK && ab && !strcmp(tree(at("b2\\closed_tree")), " a.txt"), "ifo.CopyItem.subfolder_denied_with_a_file: %08lX %d%s", hr, ab, tree(at("b2\\closed_tree")));
    CreateDirectoryA(at("b2\\broken"), NULL);
    hr = ifo(1, at("broken"), at("b2"), &ab); CHECK((FAILED(hr) || ab) && GetFileAttributesA(at("broken\\tt_breaks")) != INVALID_FILE_ATTRIBUTES, "%08lX %d", hr, ab);
}
/* the rows of sweep350 */
static const struct { const char *key, *text; } rows_350[] = {
    { "op.COPY.subfolder_denied_and_empty", "78 aborted=0; source: a.txt m y.txt z z\\in.txt; target: gone" },
    { "op.COPY.subfolder_denied_with_a_file", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "op.COPY.top_folder_denied_and_empty", "78 aborted=0; source: an empty folder; target: gone" },
    { "op.COPY.top_folder_denied_with_files", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "op.COPY.nothing_denied", "0 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.COPY.only_a_denied_empty_subfolder", "78 aborted=0; source: m; target: gone" },
    { "op.COPY.star.subfolder_denied_and_empty", "78 aborted=0; source: a.txt m y.txt z z\\in.txt; target: an empty folder" },
    { "op.COPY.star.subfolder_denied_with_a_file", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: an empty folder" },
    { "op.COPY.star.top_folder_denied_and_empty", "5 aborted=0; source: an empty folder; target: an empty folder" },
    { "op.COPY.star.top_folder_denied_with_files", "5 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: an empty folder" },
    { "op.COPY.star.nothing_denied", "0 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.COPY.star.only_a_denied_empty_subfolder", "78 aborted=0; source: m; target: an empty folder" },
    { "op.DELETE.subfolder_denied_and_empty", "78 aborted=0; source: a.txt m y.txt z z\\in.txt" },
    { "op.DELETE.subfolder_denied_with_a_file", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.DELETE.top_folder_denied_and_empty", "78 aborted=0; source: an empty folder" },
    { "op.DELETE.top_folder_denied_with_files", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.DELETE.nothing_denied", "0 aborted=0; source: gone" },
    { "op.DELETE.only_a_denied_empty_subfolder", "78 aborted=0; source: m" },
    { "op.DELETE.star.subfolder_denied_and_empty", "78 aborted=0; source: a.txt m y.txt z z\\in.txt" },
    { "op.DELETE.star.subfolder_denied_with_a_file", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.DELETE.star.top_folder_denied_and_empty", "5 aborted=0; source: an empty folder" },
    { "op.DELETE.star.top_folder_denied_with_files", "5 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.DELETE.star.nothing_denied", "0 aborted=0; source: an empty folder" },
    { "op.DELETE.star.only_a_denied_empty_subfolder", "78 aborted=0; source: m" },
    { "op.MOVE.subfolder_denied_and_empty", "0 aborted=0; source: gone; target: a.txt m y.txt z z\\in.txt" },
    { "op.MOVE.subfolder_denied_with_a_file", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.MOVE.top_folder_denied_and_empty", "0 aborted=0; source: gone; target: an empty folder" },
    { "op.MOVE.top_folder_denied_with_files", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.MOVE.nothing_denied", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.MOVE.only_a_denied_empty_subfolder", "0 aborted=0; source: gone; target: m" },
    { "op.MOVE.other_drive.subfolder_denied_and_empty", "78 aborted=0; source: a.txt m y.txt z z\\in.txt; target: gone" },
    { "op.MOVE.other_drive.subfolder_denied_with_a_file", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "op.MOVE.other_drive.top_folder_denied_and_empty", "78 aborted=0; source: an empty folder; target: gone" },
    { "op.MOVE.other_drive.top_folder_denied_with_files", "78 aborted=0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "op.MOVE.other_drive.nothing_denied", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.MOVE.other_drive.only_a_denied_empty_subfolder", "78 aborted=0; source: m; target: gone" },
    { "op.RENAME.subfolder_denied_and_empty", "0 aborted=0; source: gone; target: a.txt m y.txt z z\\in.txt" },
    { "op.RENAME.subfolder_denied_with_a_file", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.RENAME.top_folder_denied_and_empty", "0 aborted=0; source: gone; target: an empty folder" },
    { "op.RENAME.top_folder_denied_with_files", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.RENAME.nothing_denied", "0 aborted=0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "op.RENAME.only_a_denied_empty_subfolder", "0 aborted=0; source: gone; target: m" },
    { "ifo.CopyItem.subfolder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: a.txt m y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "ifo.CopyItem.subfolder_denied_with_a_file", "item=00000000 perform=00000000 aborted=00000000/1; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "ifo.CopyItem.top_folder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: an empty folder; target: gone" },
    { "ifo.CopyItem.top_folder_denied_with_files", "item=00000000 perform=00000000 aborted=00000000/1; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "ifo.CopyItem.nothing_denied", "item=00000000 perform=00000000 aborted=00000000/0; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.CopyItem.only_a_denied_empty_subfolder", "item=00000000 perform=00000000 aborted=00000000/1; source: m; target: an empty folder" },
    { "ifo.DeleteItem.subfolder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: gone" },
    { "ifo.DeleteItem.subfolder_denied_with_a_file", "item=00000000 perform=00000000 aborted=00000000/1; source: m m\\in.txt" },
    { "ifo.DeleteItem.top_folder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: gone" },
    { "ifo.DeleteItem.top_folder_denied_with_files", "item=00000000 perform=00000000 aborted=00000000/1; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.DeleteItem.nothing_denied", "item=00000000 perform=00000000 aborted=00000000/0; source: gone" },
    { "ifo.DeleteItem.only_a_denied_empty_subfolder", "item=00000000 perform=00000000 aborted=00000000/1; source: gone" },
    { "ifo.MoveItem.subfolder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: a.txt m y.txt z z\\in.txt" },
    { "ifo.MoveItem.subfolder_denied_with_a_file", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.top_folder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: an empty folder" },
    { "ifo.MoveItem.top_folder_denied_with_files", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.nothing_denied", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.only_a_denied_empty_subfolder", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: m" },
    { "ifo.MoveItem.other_drive.subfolder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: m; target: a.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.other_drive.subfolder_denied_with_a_file", "item=00000000 perform=00000000 aborted=00000000/1; source: m m\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.other_drive.top_folder_denied_and_empty", "item=00000000 perform=00000000 aborted=00000000/1; source: an empty folder; target: gone" },
    { "ifo.MoveItem.other_drive.top_folder_denied_with_files", "item=00000000 perform=00000000 aborted=00000000/1; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "ifo.MoveItem.other_drive.nothing_denied", "item=00000000 perform=00000000 aborted=00000000/0; source: gone; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "ifo.MoveItem.other_drive.only_a_denied_empty_subfolder", "item=00000000 perform=00000000 aborted=00000000/1; source: m; target: an empty folder" },
    { "prog.xcopy_E_I.subfolder_denied_and_empty", "exit code=4 output:Access denied  Unable to create directory - p00_t\\m  2 File(s) copied  ; source: a.txt m y.txt z z\\in.txt; target: a.txt y.txt" },
    { "prog.xcopy_E_I.subfolder_denied_with_a_file", "exit code=4 output:Access denied  Unable to create directory - p01_t\\m  2 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt y.txt" },
    { "prog.xcopy_E_I.top_folder_denied_and_empty", "exit code=4 output:Access denied  Unable to create directory - p02_t  0 File(s) copied  ; source: an empty folder; target: gone" },
    { "prog.xcopy_E_I.top_folder_denied_with_files", "exit code=4 output:Access denied  Unable to create directory - p03_t  0 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "prog.xcopy_E_I.nothing_denied", "exit code=0 output:4 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.xcopy_E_I.only_a_denied_empty_subfolder", "exit code=4 output:Access denied  Unable to create directory - p05_t\\m  0 File(s) copied  ; source: m; target: an empty folder" },
    { "prog.xcopy_E_I_C.subfolder_denied_and_empty", "exit code=0 output:Access denied  Unable to create directory - p10_t\\m  3 File(s) copied  ; source: a.txt m y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "prog.xcopy_E_I_C.subfolder_denied_with_a_file", "exit code=0 output:Access denied  Unable to create directory - p11_t\\m  3 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "prog.xcopy_E_I_C.top_folder_denied_and_empty", "exit code=0 output:Access denied  Unable to create directory - p12_t  File not found - *.*  0 File(s) copied  ; source: an empty folder; target: gone" },
    { "prog.xcopy_E_I_C.top_folder_denied_with_files", "exit code=0 output:Access denied  Unable to create directory - p13_t  File not found - *.*  0 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "prog.xcopy_E_I_C.nothing_denied", "exit code=0 output:4 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.xcopy_E_I_C.only_a_denied_empty_subfolder", "exit code=0 output:Access denied  Unable to create directory - p15_t\\m  0 File(s) copied  ; source: m; target: an empty folder" },
    { "prog.xcopy_S_I.subfolder_denied_and_empty", "exit code=0 output:3 File(s) copied  ; source: a.txt m y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "prog.xcopy_S_I.subfolder_denied_with_a_file", "exit code=0 output:3 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt y.txt z z\\in.txt" },
    { "prog.xcopy_S_I.top_folder_denied_and_empty", "exit code=0 output:File not found - *.*  0 File(s) copied  ; source: an empty folder; target: gone" },
    { "prog.xcopy_S_I.top_folder_denied_with_files", "exit code=0 output:File not found - *.*  0 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "prog.xcopy_S_I.nothing_denied", "exit code=0 output:4 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.xcopy_S_I.only_a_denied_empty_subfolder", "exit code=0 output:0 File(s) copied  ; source: m; target: gone" },
    { "prog.xcopy_E_I_star.subfolder_denied_and_empty", "exit code=4 output:Access denied  Unable to create directory - p30_t\\m  2 File(s) copied  ; source: a.txt m y.txt z z\\in.txt; target: a.txt y.txt" },
    { "prog.xcopy_E_I_star.subfolder_denied_with_a_file", "exit code=4 output:Access denied  Unable to create directory - p31_t\\m  2 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt y.txt" },
    { "prog.xcopy_E_I_star.top_folder_denied_and_empty", "exit code=5 output:Access is denied.   ; source: an empty folder; target: an empty folder" },
    { "prog.xcopy_E_I_star.top_folder_denied_with_files", "exit code=5 output:Access is denied.   ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: an empty folder" },
    { "prog.xcopy_E_I_star.nothing_denied", "exit code=0 output:4 File(s) copied  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.xcopy_E_I_star.only_a_denied_empty_subfolder", "exit code=4 output:Access denied  Unable to create directory - p35_t\\m  0 File(s) copied  ; source: m; target: an empty folder" },
    { "prog.rmdir_s_q.subfolder_denied_with_a_file", "exit code=0 output:p61\\m - The directory is not empty.  ; source: m m\\in.txt" },
    { "prog.rmdir_s_q.top_folder_denied_with_files", "exit code=145 output:The directory is not empty.  ; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.rmdir_s_q.subfolder_denied_and_empty", "exit code=0 output:; source: gone" },
    { "prog.rmdir_s_q.top_folder_denied_and_empty", "exit code=0 output:; source: gone" },
    { "prog.rmdir_s_q.nothing_denied", "exit code=0 output:; source: gone" },
    { "prog.rmdir_s_q.only_a_denied_empty_subfolder", "exit code=0 output:; source: gone" },
    { "prog.copy.subfolder_denied_and_empty", "exit code=0 output:p50\\a.txt  p50\\y.txt          1 file(s) copied.  ; source: a.txt m y.txt z z\\in.txt; target: an empty folder" },
    { "prog.copy.subfolder_denied_with_a_file", "exit code=0 output:p51\\a.txt  p51\\y.txt          1 file(s) copied.  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: an empty folder" },
    { "prog.copy.top_folder_denied_and_empty", "exit code=1 output:p52\\*   Access is denied.          0 file(s) copied.  ; source: an empty folder; target: gone" },
    { "prog.copy.top_folder_denied_with_files", "exit code=1 output:p53\\*   Access is denied.          0 file(s) copied.  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: gone" },
    { "prog.copy.nothing_denied", "exit code=0 output:p54\\a.txt  p54\\y.txt          1 file(s) copied.  ; source: a.txt m m\\in.txt y.txt z z\\in.txt; target: an empty folder" },
    { "prog.copy.only_a_denied_empty_subfolder", "exit code=1 output:p55\\*   The system cannot find the file specified.          0 file(s) copied.  ; source: m; target: gone" },
    { "prog.del_s_q.subfolder_denied_and_empty", "exit code=0 output:Deleted file - p70\\a.txt  Deleted file - p70\\y.txt  Deleted file - p70\\z\\in.txt  ; source: m z" },
    { "prog.del_s_q.subfolder_denied_with_a_file", "exit code=0 output:Deleted file - p71\\a.txt  Deleted file - p71\\y.txt  Deleted file - p71\\z\\in.txt  ; source: m m\\in.txt z" },
    { "prog.del_s_q.top_folder_denied_and_empty", "exit code=0 output:Could Not Find p72\\*  ; source: an empty folder" },
    { "prog.del_s_q.top_folder_denied_with_files", "exit code=0 output:Could Not Find p73\\*  ; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.del_s_q.nothing_denied", "exit code=0 output:Deleted file - p74\\a.txt  Deleted file - p74\\y.txt  Deleted file - p74\\m\\in.txt  Deleted file - p74\\z\\in.txt  ; source: m z" },
    { "prog.del_s_q.only_a_denied_empty_subfolder", "exit code=0 output:; source: m" },
    { "prog.dir_s_b.subfolder_denied_and_empty", "exit code=0 output:p80\\a.txt  p80\\m  p80\\y.txt  p80\\z  p80\\z\\in.txt  ; source: a.txt m y.txt z z\\in.txt" },
    { "prog.dir_s_b.subfolder_denied_with_a_file", "exit code=0 output:p81\\a.txt  p81\\m  p81\\y.txt  p81\\z  p81\\z\\in.txt  ; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.dir_s_b.top_folder_denied_and_empty", "exit code=1 output:File Not Found  ; source: an empty folder" },
    { "prog.dir_s_b.top_folder_denied_with_files", "exit code=1 output:File Not Found  ; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.dir_s_b.nothing_denied", "exit code=0 output:p84\\a.txt  p84\\m  p84\\y.txt  p84\\z  p84\\m\\in.txt  p84\\z\\in.txt  ; source: a.txt m m\\in.txt y.txt z z\\in.txt" },
    { "prog.dir_s_b.only_a_denied_empty_subfolder", "exit code=0 output:p85\\m  ; source: m" },
};
static const char *const what[] = { "subfolder_denied_and_empty", "subfolder_denied_with_a_file", "top_folder_denied_and_empty", "top_folder_denied_with_files", "nothing_denied", "only_a_denied_empty_subfolder" };
static const char *const nm[] = { "a.txt", "m", "m\\in.txt", "y.txt", "z", "z\\in.txt" };
#define NOLIST "D:P(D;;0x1;;;WD)(A;OICI;FA;;;WD)"
static void make(const char *s, int k)
{
    CreateDirectoryA(s, NULL); acl(s, "D:P(A;OICI;FA;;;WD)");
    for (int i = 0; i < 6; i++) {
        if (k == 2 || ((k == 0 || k == 5) && i == 2) || (k == 5 && i != 1)) continue;
        if (i == 1 || i == 4) CreateDirectoryA(in(s, nm[i]), NULL);
        else CloseHandle(CreateFileA(in(s, nm[i]), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    }
    if (k < 2 || k == 5) acl(in(s, "m"), NOLIST);
    if (k == 2 || k == 3) acl(s, NOLIST);
}
static void left(const char *n, const char *s)
{
    SAY("; %s:", n);
    if (GetFileAttributesA(s) == INVALID_FILE_ATTRIBUTES) { SAY(" gone"); return; }
    for (int i = 0; i < 6; i++) if (GetFileAttributesA(in(s, nm[i])) != INVALID_FILE_ATTRIBUTES) SAY(" %s", nm[i]);
    if (g_t[strlen(g_t) - 1] == ':') SAY(" an empty folder");
}
static char g_out[3000];
static DWORD run_cmd(char *c)   /* the exit code; what it said is in g_out */
{
    DWORD e = 0, g = 0;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; PROCESS_INFORMATION pi; STARTUPINFOA si = { sizeof si };
    HANDLE h = CreateFileA(at("out.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h;
    memset(g_out, 0, sizeof g_out);
    if (!CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { SAY("not started %lu", GLE); CloseHandle(h); return ~0u; }
    WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &e);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, g_out, sizeof g_out - 1, &g, NULL); CloseHandle(h);
    return e;
}
static void run_prog(const char *opts, const char *s, const char *d)
{
    char c[3 * MAX_PATH], dir[MAX_PATH], *q, *z, *b = g_out;
    if (!strcmp(opts, "rmdir")) snprintf(c, sizeof c, "cmd.exe /c rmdir /s /q \"%s\"", s);
    else if (!strncmp(opts, "prog.copy", 9)) snprintf(c, sizeof c, "cmd.exe /c copy \"%s\" \"%s\"", s, d);
    else if (!strncmp(opts, "prog.del", 8)) snprintf(c, sizeof c, "cmd.exe /c del /s /q \"%s\"", s);
    else if (!strncmp(opts, "prog.dir", 8)) snprintf(c, sizeof c, "cmd.exe /c dir /s /b \"%s\"", s);
    else snprintf(c, sizeof c, "xcopy.exe \"%s%s\" \"%s\" %s", s, strstr(opts, "star") ? "\\*" : "", d, strstr(opts, "S_I") ? "/S /I /Q" : strstr(opts, "I_C") ? "/E /I /Q /C" : "/E /I /Q");
    SAY("exit code=%lu output:", run_cmd(c));
    snprintf(dir, sizeof dir, "%s\\", D);
    for (q = b; *q; q++) if (*q == '\r' || *q == '\n' || *q == '\t') *q = ' ';
    for (q = b; (z = strstr(q, dir)); q = z + strlen(dir)) { *z = 0; SAY("%s", q); }
    SAY("%s", q);
}
static void rows(const char *other, int progs)
{
    CoInitialize(NULL);
    for (int i = 0; i < (int)(sizeof rows_350 / sizeof *rows_350); i++) {
        const char *key = rows_350[i].key; char s[MAX_PATH], d[MAX_PATH], n[12]; int k = 0;
        while (!strstr(key, what[k])) k++;
        const int cmd = !strncmp(key, "prog.copy", 9) || !strncmp(key, "prog.d", 6);
        if (progs != (strncmp(key, "prog.", 5) ? 0 : 1 + cmd)) continue;
        /* (the names in the recorded output of the programs: p00 is the first command, the first shape) */
        const char *t = progs ? rows_350[i].text + 1 : NULL;
        while (t && *t && !(strchr(" :", t[-1]) && *t == 'p' && isdigit((unsigned char)t[1]) && isdigit((unsigned char)t[2]))) t++;
        if (t && *t) snprintf(n, sizeof n, "%.3s", t); else snprintf(n, sizeof n, "r%d", i);
        const int away = strstr(key, "other_drive") != NULL, star = strstr(key, ".star.") != NULL;
        snprintf(s, sizeof s, "%s", at(n)); snprintf(d, sizeof d, "%s\\%s_t", away ? other : D, n);
        make(s, k); g_t[0] = 0;
        if (progs) run_prog(strstr(key, "rmdir") ? "rmdir" : key, s, d);
        else if (!strncmp(key, "op.", 3)) {
            SHFILEOPSTRUCTW o = { 0 };
            if (star) CreateDirectoryA(d, NULL);
            o.wFunc = strstr(key, "COPY") ? FO_COPY : strstr(key, "DELETE") ? FO_DELETE : strstr(key, "MOVE") ? FO_MOVE : FO_RENAME;
            o.pFrom = w(star ? in(s, "*") : s); o.pTo = o.wFunc == FO_DELETE ? NULL : w(d);
            o.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI;
            int r = SHFileOperationW(&o); SAY("%X aborted=%d", r, o.fAnyOperationsAborted);
        } else {
            BOOL ab = 5; HRESULT hr;
            CreateDirectoryA(d, NULL);
            hr = ifo(strstr(key, "Copy") ? 0 : strstr(key, "Move") ? 1 : 2, s, d, &ab);
            SAY("item=00000000 perform=%08lX aborted=00000000/%d", hr, ab);
        }
        const int no_target = strstr(key, "DELETE") || strstr(key, "DeleteItem") || strstr(key, "rmdir") || !strncmp(key, "prog.d", 6);
        left("source", s);
        if (!no_target) left("target", !strncmp(key, "ifo.", 4) ? in(d, n) : d);
        CHECK(!strcmp(g_t, rows_350[i].text), "%s\n  Windows: %s\n  here:    %s", key, rows_350[i].text, g_t);
    }
}
/* cmd.exe: a list that breaks off, a full disk, a read error, a file in use: an exit code and the system's text, and no file lost */
static DWORD cmd(const char *fmt, ...)   /* @ in it: the folder of the test */
{
    char f[600], c[3000]; int n = snprintf(c, sizeof c, "cmd.exe /c "); va_list a;
    va_start(a, fmt); vsnprintf(f, sizeof f, fmt, a); va_end(a);
    for (const char *p = f; *p; p++) n += *p == '@' ? snprintf(c + n, sizeof c - n, "%s", D) : (c[n] = *p, c[n + 1] = 0, 1);
    return run_cmd(c);
}
static int there(const char *dir) { int n = 0; for (int i = 1; i < 4; i++) { char x[8]; snprintf(x, sizeof x, "x%d", i); n += GetFileAttributesA(in(at(dir), x)) != INVALID_FILE_ATTRIBUTES; } return n; }
static int is(const char *leaf) { return GetFileAttributesA(at(leaf)) != INVALID_FILE_ATTRIBUTES; }
static DWORD size(const char *leaf) { WIN32_FILE_ATTRIBUTE_DATA d = { 0 }; return GetFileAttributesExA(at(leaf), GetFileExInfoStandard, &d) ? d.nFileSizeLow : ~0u; }
#define IO_ERR "The request could not be performed because of an I/O device error."
#define FULL "There is not enough space on the disk."
#define IN_USE "The process cannot access the file because it is being used by another process."
#define SAID(c, code, text) do { DWORD e_ = (c); CHECK(e_ == (code) && strstr(g_out, text), "exit code %lu, said: %s", e_, g_out); } while (0)
/* several files to a target that is no folder: all of them are still there, whole */
static void parts(void)
{
    CreateDirectoryA(at("p"), NULL);
    for (int i = 1; i < 4; i++) {
        char x[8]; DWORD n; snprintf(x, sizeof x, "p\\x%d", i);
        HANDLE h = CreateFileA(at(x), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "333", i, &n, NULL); CloseHandle(h);
    }
}
static void targets(void)
{
    static const char *const no[] = { "nodir\\", "nodir\\y" }, *const dev[] = { "nul", "nul:", "con", "\\\\.\\nul" };
#define WHOLE() (size("p\\x1") == 1 && size("p\\x2") == 2 && size("p\\x3") == 3)
    for (int i = 0; i < 2; i++) {
        parts(); SAID(cmd("move /y @\\p\\* @\\%s", no[i]), 1, "Cannot move multiple files to a single file."); CHECK(WHOLE() && !is("nodir"), "%s", no[i]);
        parts(); DeleteFileA(at("nodir")); SAID(cmd("copy /b @\\p\\* @\\%s", no[i]), 1, "0 file(s) copied."); CHECK(WHOLE() && !is("nodir"), "%s", no[i]);
        SAID(cmd("copy /a @\\p\\* @\\%s", no[i]), 1, "0 file(s) copied."); CHECK(WHOLE() && !is("nodir"), "%s: size %lu", no[i], size("nodir"));
        SAID(cmd("copy /b @\\p\\x2+@\\p\\x3 @\\%s", no[i]), 1, "0 file(s) copied."); CHECK(WHOLE() && !is("nodir"), "%s: size %lu", no[i], size("nodir"));
        DeleteFileA(at("nodir"));
    }
    for (int i = 0; i < 4; i++) {
        parts(); SAID(cmd("move /y @\\p\\* %s", dev[i]), 1, "Cannot move multiple files to a single file."); CHECK(WHOLE(), "%s", dev[i]);
        parts(); SAID(cmd("copy /b @\\p\\x2+@\\p\\x3 %s", dev[i]), 0, "1 file(s) copied."); CHECK(WHOLE(), "%s", dev[i]);
        SAID(cmd("copy /b @\\p\\* %s", dev[i]), 0, "file(s) copied."); CHECK(WHOLE(), "%s", dev[i]);
    }
}
static void broken(void)
{
    CreateDirectoryA(at("to"), NULL); CreateDirectoryA(at("moved"), NULL);
    SAID(cmd("copy @\\b_copy\\* @\\to"), 1, IO_ERR); CHECK(there("to") == 3 && there("b_copy") == 3, "%d", there("to"));
    SAID(cmd("copy /b @\\b_copy\\* @\\joined"), 1, IO_ERR); CHECK(!is("joined"));
    SAID(cmd("move @\\b_move\\* @\\moved"), 1, IO_ERR); CHECK(there("moved") == 3 && !there("b_move") && is("b_move\\tt_breaks"), "%d", there("moved"));
    SAID(cmd("ren @\\b_ren\\x* *.y"), 1, IO_ERR); CHECK(is("b_ren\\x1.y"));
    SAID(cmd("type @\\b_copy\\x*"), 1, IO_ERR);
    SAID(cmd("dir /b @\\b_copy"), 1, IO_ERR); CHECK(strstr(g_out, "x1"), "%s", g_out);
    SAID(cmd("for %%f in (@\\b_copy\\*) do echo %%f"), 1, IO_ERR); CHECK(strstr(g_out, "x1"), "%s", g_out);
    SAID(cmd("for /r @\\b_copy %%f in (*) do echo %%f"), 1, IO_ERR);
    SAID(cmd("del /q @\\b_del\\*"), 0, IO_ERR); CHECK(!there("b_del") && is("b_del\\tt_breaks"));
    SAID(cmd("del /q @\\tt_empty\\"), 0, "\\cmd\\tt_empty\\*");
    SAID(cmd("rd /s /q @\\b_rd"), 145, "The directory is not empty."); CHECK(is("b_rd\\tt_breaks"));
    /* several files moved to one name that is no folder: each would replace the one before */
    SAID(cmd("move /y @\\whole\\* @\\no_folder"), 1, "Cannot move multiple files to a single file."); CHECK(there("whole") == 3 && !is("no_folder"));
    targets();
}
static void full(const char *other)
{
    HANDLE h; DWORD n;
    h = CreateFileA(at("data.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "hello\r\n", 7, &n, NULL); CloseHandle(h);
    SAID(cmd("echo x >Z:\\dev\\full"), 1, FULL);
    SAID(cmd("echo x >>@\\tt_full_log"), 1, FULL);
    SAID(cmd("type @\\data.txt >Z:\\dev\\full"), 1, FULL);
    SAID(cmd("dir /b @ >Z:\\dev\\full"), 1, FULL);
    SAID(cmd("set >Z:\\dev\\full"), 1, FULL);
    SAID(cmd("copy @\\data.txt @\\tt_full_c"), 1, FULL); CHECK(!is("tt_full_c"));
    SAID(cmd("copy /a @\\data.txt @\\tt_full_a"), 1, FULL);
    SAID(cmd("move @\\data.txt %s\\tt_full_m", other), 1, FULL); CHECK(size("data.txt") == 7, "%lu", size("data.txt"));
    /* a+b to a: what a had is still there */
    SAID(cmd("copy /b @\\tt_full_first+@\\data.txt @\\tt_full_first"), 1, FULL); CHECK(size("tt_full_first") == 5, "%lu", size("tt_full_first"));
    SAID(cmd("copy /b @\\data.txt+@\\tt_unreadable @\\joined"), 1, IO_ERR); CHECK(!is("joined"));
    SAID(cmd("copy /a @\\tt_unreadable @\\joined"), 1, IO_ERR); CHECK(!is("joined"));
    SAID(cmd("type @\\tt_unreadable"), 1, IO_ERR);
    /* with room: a+b to a shorter by what follows the end */
    SAID(cmd("copy /b @\\data.txt+@\\data.txt @\\data.txt"), 0, "1 file(s) copied."); CHECK(size("data.txt") == 7, "%lu", size("data.txt"));
    h = CreateFileA(at("held.txt"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    SAID(cmd("del /q @\\held.txt"), 0, IN_USE);
    SAID(cmd("copy @\\held.txt @\\c.txt"), 1, IN_USE);
    SAID(cmd("ren @\\held.txt c.txt"), 1, IN_USE);
    CHECK(is("held.txt") && !is("c.txt"));
    CloseHandle(h);
}
/* the walks of the runtime itself */
static void walks(void)
{
    /* a folder whose first name cannot be read is not an empty one: no junction may cover what is in it */
    static const WCHAR to[] = L"\\??\\C:\\windows"; BYTE b[100] = { 0 }; DWORD n; const WORD l = sizeof to - 2;
    *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT; *(WORD *)(b + 4) = 8 + l + 4; *(WORD *)(b + 10) = l; *(WORD *)(b + 12) = l + 2; memcpy(b + 16, to, l);
    HANDLE h = CreateFileA(at("tt_first_held"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BOOL ok = DeviceIoControl(h, 0x900A4 /* FSCTL_SET_REPARSE_POINT */, b, 8 + 8 + l + 4, NULL, 0, &n, NULL);
    CHECK(!ok && GLE == ERROR_DIR_NOT_EMPTY, "%d %lu", ok, GLE);
    CloseHandle(h);
    /* nor is it one that a handle can delete */
    FILE_DISPOSITION_INFO del = { TRUE };
    h = CreateFileA(at("tt_first_held"), DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    ok = SetFileInformationByHandle(h, FileDispositionInfo, &del, sizeof del);
    CHECK(!ok && GLE == ERROR_DIR_NOT_EMPTY, "%d %lu", ok, GLE);
    CloseHandle(h);
    /* lists.sh: no file keeps its descriptor */
    static const char *const f[] = { "sd\\x1", "sd\\x2", "sd\\x3" };
    for (int i = 0; i < 3; i++) acl(at(f[i]), "D:P(A;;FA;;;WD)");
    SHFILEOPSTRUCTW o = { 0 };
    o.wFunc = FO_MOVE; o.pFrom = w(at("sd")); o.pTo = w(at("tt_eintr_sd")); o.fFlags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION | FOF_NOCOPYSECURITYATTRIBS;
    int r = SHFileOperationW(&o); CHECK(!r && there("tt_eintr_sd") == 3, "%X", r);
    /* lists.sh: a folder in the bin, a drive Q: */
    HRESULT hr = SHEmptyRecycleBinW(NULL, NULL, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND); CHECK(hr == S_OK, "%08lX", hr);
    CHECK(GetLogicalDrives() >> 16 & 1, "%lX", GetLogicalDrives());
}
/* the FileSystemObject's CopyFolder */
static HRESULT copy_folder(IDispatch *fso, const char *from, const char *to)
{
    DISPID id; WCHAR *n = (WCHAR *)L"CopyFolder"; VARIANT v[2]; DISPPARAMS p = { v, NULL, 2, 0 }; EXCEPINFO x = { 0 };
    v[1].vt = v[0].vt = VT_BSTR; v[1].bstrVal = SysAllocString(w(from)); v[0].bstrVal = SysAllocString(w(to));
    HRESULT hr = IDispatch_GetIDsOfNames(fso, &IID_NULL, &n, 1, 0, &id);
    CHECK(hr == S_OK, "%08lX", hr);
    hr = IDispatch_Invoke(fso, id, &IID_NULL, 0, DISPATCH_METHOD, &p, NULL, &x, NULL);
    VariantClear(&v[0]); VariantClear(&v[1]);
    return hr;
}
static void script(void)
{
    CLSID c; IDispatch *fso = NULL; HRESULT hr;
    CoInitialize(NULL);
    CHECK(CLSIDFromProgID(L"Scripting.FileSystemObject", &c) == S_OK && CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso) == S_OK);
    if (!fso) return;
    hr = copy_folder(fso, at("whole"), at("f1")); CHECK(hr == S_OK && GetFileAttributesA(at("f1\\x2")) != INVALID_FILE_ATTRIBUTES, "%08lX", hr);
    hr = copy_folder(fso, at("broken_tree"), at("f2")); CHECK(FAILED(hr), "%08lX", hr);
    hr = copy_folder(fso, at("closed_tree"), at("f3")); CHECK(FAILED(hr), "%08lX", hr);
    CreateDirectoryA(at("f4"), NULL);
    hr = copy_folder(fso, at("broken\\d*"), at("f4")); CHECK(FAILED(hr), "%08lX", hr);
    IDispatch_Release(fso);
}

static DWORD xcopy_with(const char *from, const char *to, const char *more)
{
    char cmd[2 * MAX_PATH + 40]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD c = 259;
    snprintf(cmd, sizeof cmd, "xcopy.exe \"%s\" \"%s\" /E /I /Y /Q%s", from, to, more);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%lu", GLE);
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &c);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return c;
}
static DWORD xcopy(const char *from, const char *to) { return xcopy_with(from, to, ""); }
static void copies(void)
{
    DWORD c;
    CHECK((c = xcopy(at("whole"), at("x1"))) == 0 && GetFileAttributesA(at("x1\\x3")) != INVALID_FILE_ATTRIBUTES, "%lu", c);
    CHECK((c = xcopy(at("broken_tree"), at("x2"))) == 5, "%lu", c);
    CHECK((c = xcopy(at("closed_tree"), at("x3"))) == 4, "prog.xcopy_E_I.subfolder_denied_with_a_file: %lu", c);
    /* /L only lists: a folder that may not be listed ends nothing (as main; Windows not asked), whether the host or the descriptor denies it */
    CHECK((c = xcopy_with(at("closed_tree"), at("x4"), " /L")) == 0, "%lu", c);
    CHECK((c = xcopy_with(at("closed_tree\\*"), at("x4"), " /L")) == 0, "%lu", c);
    make(at("denied"), 1);
    CHECK((c = xcopy_with(at("denied"), at("x4"), " /L")) == 0, "%lu", c);
    acl(at("denied"), NOLIST);
    CHECK((c = xcopy_with(at("denied\\*"), at("x4"), " /L")) == 0, "%lu", c);
    CHECK(GetFileAttributesA(at("x4")) == INVALID_FILE_ATTRIBUTES);
}

/* ---- SIB4-7 */
static void phonebook(const char *entry)
{
    static BYTE b[16384]; RASENTRYW *e = (RASENTRYW *)b; DWORD cb = 0, r;
    RasGetEntryPropertiesW(NULL, NULL, NULL, &cb, NULL, NULL);
    e->dwSize = cb;
    CHECK(!(r = RasGetEntryPropertiesW(NULL, L"", e, &cb, NULL, NULL)), "%lu", r);
    e->dwType = RASET_Vpn; lstrcpyW(e->szDeviceType, L"vpn"); lstrcpyW(e->szDeviceName, L"WAN Miniport (PPTP)"); lstrcpyW(e->szLocalPhoneNumber, L"vpn.example.com");
    CHECK(!(r = RasSetEntryPropertiesW(w(at("book.pbk")), w(entry), e, e->dwSize, NULL, 0)), "%lu", r);
}

/* ---- SIB4-11 */
static void sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0; UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiViewClose(v); MsiCloseHandle(v); }
    CHECK(!r, "%s: %u", q, r);
}
static UINT move_files(const char *from, const char *to)
{
    MSIHANDLE db = 0; char p[MAX_PATH], cmd[2 * MAX_PATH + 40];
    snprintf(p, sizeof p, "%s", at("move.msi")); DeleteFileA(p);
    CHECK(!MsiOpenDatabaseA(p, MSIDBOPEN_CREATEDIRECT, &db));
    sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)");
    sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    sql(db, "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)");
    sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')");
    sql(db, "CREATE TABLE `MoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `SourceName` CHAR(255), `DestName` CHAR(255), `SourceFolder` CHAR(72), `DestFolder` CHAR(72) NOT NULL, `Options` SHORT NOT NULL PRIMARY KEY `FileKey`)");
    sql(db, "INSERT INTO `MoveFile` (`FileKey`, `Component_`, `SourceName`, `SourceFolder`, `DestFolder`, `Options`) VALUES ('m1', 'C1', 'x*', 'MFSRC', 'MFDST', 1)");
    sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    static const struct { const char *a; int n; } seq[] = { { "CostInitialize", 800 }, { "CostFinalize", 1000 }, { "InstallInitialize", 1500 }, { "MoveFiles", 3800 }, { "InstallFinalize", 6600 } };
    for (int i = 0; i < 5; i++) { snprintf(cmd, sizeof cmd, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %d)", seq[i].a, seq[i].n); sql(db, cmd); }
    CHECK(!MsiDatabaseCommit(db));
    MsiCloseHandle(db);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    snprintf(cmd, sizeof cmd, "MFSRC=\"%s\" MFDST=\"%s\"", from, to);
    return MsiInstallProductA(p, cmd);
}
static void installer(void)
{
    UINT r;
    CreateDirectoryA(at("to"), NULL);
    CHECK((r = move_files(at("broken"), at("to"))) == ERROR_INSTALL_FAILURE, "%u", r);
    for (int i = 1; i < 4; i++) { char n[8]; snprintf(n, sizeof n, "x%d", i); CHECK(GetFileAttributesA(in(at("broken"), n)) != INVALID_FILE_ATTRIBUTES, "%s was moved by an installation that failed", n); }
    CHECK((r = move_files(at("tt_first"), at("to"))) == ERROR_INSTALL_FAILURE, "a listing that breaks off at the first name: %u", r);
    static const char *const none[] = { "loop", "missing", "tt_empty" };   /* no folder, or nothing in it: no broken listing */
    for (int i = 0; i < 3; i++) CHECK(!(r = move_files(at(none[i]), at("to"))), "%s: %u", none[i], r);
    CHECK(!(r = move_files(at("whole"), at("to"))), "%u", r);
    CHECK(GetFileAttributesA(at("to\\x3")) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(at("whole\\x3")) == INVALID_FILE_ATTRIBUTES);
}
static void small(void)
{
    /* link marks: no room for the second one, and the folder cannot be read for those that are not needed any more */
    CHECK(CreateSymbolicLinkA(at("tt_first\\one"), "..\\whole\\x1", 2), "%lu", GLE);
    DWORD a = GetFileAttributesA(at("tt_first\\one"));
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT), "%lX", a);
    CHECK(CreateSymbolicLinkA(at("tt_first\\two"), "..\\whole\\x2", 2), "%lu", GLE);
    a = GetFileAttributesA(at("tt_first\\one"));
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT), "the first link lost its mark: %lX", a);

    /* extended attributes, their list grown between two calls */
    HMODULE m = GetModuleHandleA("ntdll.dll"); IO_STATUS_BLOCK io; NTSTATUS s;
    NTSTATUS (WINAPI *set)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG) = (void *)GetProcAddress(m, "NtSetEaFile");
    NTSTATUS (WINAPI *get)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, BOOLEAN, void *, ULONG, ULONG *, BOOLEAN) = (void *)GetProcAddress(m, "NtQueryEaFile");
    static const BYTE ea[16] __attribute__((aligned(4))) = { 0, 0, 0, 0, 0, 4, 3, 0, 'T', 'E', 'S', 'T', 0, 'a', 'b', 'c' };
    HANDLE h = CreateFileA(at("tt_grows"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(!(s = set(h, &io, (void *)ea, 16)), "%08lX", s);
    for (int i = 0; i < 2; i++) { memset(nb, 0, 64); CHECK(!(s = get(h, &io, nb, 64, FALSE, NULL, 0, NULL, TRUE)) && !memcmp(nb + 8, "TEST\0abc", 8), "%08lX", s); }
    CloseHandle(h);
    CHECK(MoveFileA(at("tt_grows"), at("tt_endless")), "%lu", GLE);
    h = dir("."); s = query(h, L"tt_endless", FALSE); CHECK(!s, "a list that says each time that it has grown: %08lX", s); CloseHandle(h);
    CHECK(MoveFileA(at("tt_endless"), at("tt_grows")), "%lu", GLE);
    for (int i = 0; i < 2; i++) { h = dir("."); s = query(h, L"tt_grows", FALSE); CHECK(!s && *(ULONG *)(nb + 64) == 16, "%08lX, EaSize %lu", s, *(ULONG *)(nb + 64)); CloseHandle(h); }

    /* the recycle bin */
    SHQUERYRBINFO q = { sizeof q }; HRESULT hr;
    CHECK(FAILED(hr = SHQueryRecycleBinW(NULL, &q)), "%08lX, %d items", hr, (int)q.i64NumItems);
    CHECK(FAILED(hr = SHEmptyRecycleBinW(NULL, NULL, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND)), "%08lX", hr);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) return 2;
    D = argv[2];
    qdf = (qdf_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    if (!strcmp(argv[1], "find")) find();
    else if (!strcmp(argv[1], "nt")) nt();
    else if (!strcmp(argv[1], "shell") && argc > 3) shell(argv[3]);
    else if (!strcmp(argv[1], "rows") && argc > 3) rows(argv[3], 0);
    else if (!strcmp(argv[1], "progs") && argc > 3) rows(argv[3], 1);
    else if (!strcmp(argv[1], "cmdrows") && argc > 3) rows(argv[3], 2);
    else if (!strcmp(argv[1], "cmd")) broken();
    else if (!strcmp(argv[1], "cmdfull") && argc > 3) full(argv[3]);
    else if (!strcmp(argv[1], "walks")) walks();
    else if (!strcmp(argv[1], "script")) script();
    else if (!strcmp(argv[1], "xcopy")) copies();
    else if (!strcmp(argv[1], "pbk") && argc > 3) phonebook(argv[3]);
    else if (!strcmp(argv[1], "msi")) installer();
    else if (!strcmp(argv[1], "small")) small();
    else return 2;
    if (g_fail) { printf("%s: %d failed\n", argv[1], g_fail); return 1; }
    printf("part %s ok\n", argv[1]);
    return 0;
}
