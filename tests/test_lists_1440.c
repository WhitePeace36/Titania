/*
 * An error in the middle of a folder listing or of a list of attributes is no end of it (batch LISTS). Started by lists.sh: PART FOLDER [MORE].
 * Recorded on Windows 11 26100, x64 = x86: sweep337 shell.* (a folder in the tree that may not be listed: 78h and nothing is copied or deleted, a move
 * goes through). The errors of a disk or a server cannot be recorded; their codes are the documented ones of the Linux error.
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
    if (SUCCEEDED(hr)) hr = move ? IFileOperation_MoveItem(fo, a, b, NULL, NULL) : IFileOperation_CopyItem(fo, a, b, NULL, NULL);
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
    r = op(FO_MOVE, at("closed_empty"), in(other, "c3")); CHECK(!r && GetFileAttributesA(at("closed_empty")) == INVALID_FILE_ATTRIBUTES, "an empty one is lost to nobody: %X", r);
    /* a listing that breaks off */
    r = op(FO_COPY, at("broken_tree"), at("b1")); CHECK(r == ERROR_IO_DEVICE && GetFileAttributesA(at("b1")) == INVALID_FILE_ATTRIBUTES, "%X", r);
    CreateDirectoryA(at("b2"), NULL);
    r = op(FO_COPY, at("broken\\*"), at("b2")); CHECK(r == ERROR_IO_DEVICE, "%X", r);
    r = op(FO_COPY, at("whole\\none*"), at("b2")); CHECK(!r, "a mask without a match: %X", r);
    r = op(FO_DELETE, at("broken_tree"), NULL); CHECK(r == ERROR_IO_DEVICE && GetFileAttributesA(at("broken_tree\\first.txt")) != INVALID_FILE_ATTRIBUTES, "%X", r);
    CoInitialize(NULL);
    hr = ifo(0, at("closed_tree"), at("b2"), &ab); CHECK(hr == E_ACCESSDENIED && GetFileAttributesA(at("b2\\closed_tree")) == INVALID_FILE_ATTRIBUTES, "%08lX", hr);
    CreateDirectoryA(at("b2\\broken"), NULL);
    hr = ifo(1, at("broken"), at("b2"), &ab); CHECK((FAILED(hr) || ab) && GetFileAttributesA(at("broken\\tt_breaks")) != INVALID_FILE_ATTRIBUTES, "%08lX %d", hr, ab);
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

static DWORD xcopy(const char *from, const char *to)
{
    char cmd[2 * MAX_PATH + 40]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD c = 259;
    snprintf(cmd, sizeof cmd, "xcopy.exe \"%s\" \"%s\" /E /I /Y /Q", from, to);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%lu", GLE);
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &c);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return c;
}
static void copies(void)
{
    DWORD c;
    CHECK((c = xcopy(at("whole"), at("x1"))) == 0 && GetFileAttributesA(at("x1\\x3")) != INVALID_FILE_ATTRIBUTES, "%lu", c);
    CHECK((c = xcopy(at("broken_tree"), at("x2"))) == 5, "%lu", c);
    CHECK((c = xcopy(at("closed_tree"), at("x3"))) == 5, "%lu", c);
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
