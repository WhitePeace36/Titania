/*
 * What a file system says late (batch FILE-CLOSE). PART:
 *   copy     with list_faults.so: closing a file that was written with "tt_quota" in its path says EDQUOT, as NFS, SMB, FUSE and quotas do when they
 *            take the last data only then. A copy, a move to another file system and a shell move are no success; the source stays, no cut copy does
 *   save     the same for an .ini file (its old content stays), a download, and files out of a cabinet or a packed file
 *   map      with list_faults.so: a file with "tt_direct" in its path has no shared pages, as on FUSE with direct_io: it can be mapped for reading
 *   through  with folder_during.so and $TT_SYNC_LOG: MOVEFILE_WRITE_THROUGH returns when the folders are on the disk, too; nothing is synced without it
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <lzexpand.h>
#include <setupapi.h>
#include <shellapi.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define GONE(p) (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)

static char D[MAX_PATH], O[MAX_PATH];   /* on two file systems */
static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    memset(r, 0, MAX_PATH);
    snprintf(r, MAX_PATH - 1, "%s\\%s", dir, leaf);
    return r;
}
static const char *at(const char *leaf) { return in(D, leaf); }
static const WCHAR *w(const char *s)
{
    static WCHAR b[4][MAX_PATH]; static int i;
    WCHAR *r = b[i++ & 3];
    MultiByteToWideChar(CP_ACP, 0, s, -1, r, MAX_PATH);
    return r;
}
static void put(const char *path, const void *data, DWORD n)
{
    DWORD got = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &got, NULL) && got == n, "%s: %lu", path, GLE);
    CHECK(CloseHandle(h), "%s: CloseHandle tells no late error", path);
}
static BOOL holds(const char *path, const char *text)
{
    char b[256]; DWORD n = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    const BOOL ok = h != INVALID_HANDLE_VALUE && ReadFile(h, b, sizeof b, &n, NULL) && n == strlen(text) && !memcmp(b, text, n);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}

static void copy(void)
{
    char from[MAX_PATH + 1] = "", to[MAX_PATH], far_to[MAX_PATH + 1] = "";   /* (SHFileOperation wants two NULs) */
    strcpy(from, at("from")); strcpy(to, at("tt_quota")); strcpy(far_to, in(O, "tt_quota"));
    put(from, "all of it", 9);
    for (int there = 0; there < 2; there++) {
        BOOL r; HRESULT hr;
        if (there) put(to, "old", 3);
        SetLastError(0); r = CopyFileW(w(from), w(to), FALSE);
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(to), "%d: %d, %lu", there, r, GLE);
        if (there) put(to, "old", 3);
        SetLastError(0); r = CopyFileExW(w(from), w(to), NULL, NULL, NULL, 0);
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(to), "%d: %d, %lu", there, r, GLE);
        if (there) put(to, "old", 3);
        hr = CopyFile2(w(from), w(to), NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_DISK_FULL) && GONE(to), "%d: %08lx", there, hr);
        if (there) put(far_to, "old", 3);
        SetLastError(0); r = MoveFileExA(from, far_to, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING);   /* (here fsync finds nothing: a FUSE server without it) */
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(far_to), "%d: %d, %lu", there, r, GLE);
        CHECK(holds(from, "all of it"), "%d: the source is gone", there);
        put(from, "all of it", 9);
    }
    SHFILEOPSTRUCTA op = { NULL, FO_MOVE, from, far_to, FOF_NO_UI };
    int e = SHFileOperationA(&op);
    CHECK((e || op.fAnyOperationsAborted) && holds(from, "all of it") && GONE(far_to), "SHFileOperation %#x", e);
    CHECK(CopyFileA(from, at("good"), TRUE) && holds(at("good"), "all of it"), "%lu", GLE);
    CHECK(MoveFileA(at("good"), in(O, "good")) && holds(in(O, "good"), "all of it") && GONE(at("good")), "%lu", GLE);
}

static DWORD cabinet(BYTE *b, const char *name, const char *text)   /* one file, not compressed */
{
    const DWORD n = (DWORD)strlen(text), len = (DWORD)strlen(name) + 1, data = 36 + 8 + 16 + len;
    memset(b, 0, data + 8);
    memcpy(b, "MSCF", 4);
    *(DWORD *)(b + 8) = data + 8 + n;
    *(DWORD *)(b + 16) = 36 + 8;
    b[24] = 3; b[25] = 1; b[26] = 1; b[28] = 1;   /* version, one folder, one file */
    *(DWORD *)(b + 36) = data; b[40] = 1;         /* the folder: one block */
    *(DWORD *)(b + 44) = n;
    *(WORD *)(b + 54) = 0x5821; b[58] = 0x20;
    memcpy(b + 60, name, len);
    *(WORD *)(b + data + 4) = *(WORD *)(b + data + 6) = (WORD)n;
    memcpy(b + data + 8, text, n);
    return data + 8 + n;
}
static void save(void)
{
    static const char old[] = "[a]\r\nkey=old value\r\n[b]\r\nx=1\r\n";
    struct { INT size, oper, type; BOOL error; void *list; INT count, what; char to[MAX_PATH], now[MAX_PATH], rest[MAX_PATH]; void *filter; } s;
    static BYTE b[512] __attribute__((aligned(4)));
    char full[MAX_PATH], ini[MAX_PATH], cab[MAX_PATH], url[MAX_PATH + 16];
    BOOL r;

    strcpy(full, at("tt_quota.txt")); strcpy(ini, at("tt_quota.ini")); strcpy(cab, at("one.cab"));
    put(ini, old, sizeof old - 1);
    static const char *const v[] = { "a new value that is longer", "new", "new value" };
    for (int i = 0; i < 3; i++) {
        SetLastError(0); r = WritePrivateProfileStringA("a", "key", v[i], ini);
        CHECK(!r && GLE == ERROR_DISK_FULL && holds(ini, old), "'%s': %d, %lu", v[i], r, GLE);
    }
    CHECK(WritePrivateProfileStringA("a", "key", "v", at("good.ini")) && holds(at("good.ini"), "[a]\r\nkey=v\r\n"), "%lu", GLE);

    put(at("from"), "all of it", 9);
    snprintf(url, sizeof url, "file:///%s", at("from"));
    for (char *c = url; *c; c++) if (*c == '\\') *c = '/';
    HRESULT hr = URLDownloadToFileA(NULL, url, full, 0, NULL);
    CHECK(FAILED(hr) && GONE(full), "%08lx", hr);
    hr = URLDownloadToFileA(NULL, url, at("good"), 0, NULL);
    CHECK(hr == S_OK && holds(at("good"), "all of it"), "%08lx", hr);

    put(cab, b, cabinet(b, "tt_quota.txt", "packed"));
    HRESULT (WINAPI *extract)(void *, const char *) = (void *)GetProcAddress(LoadLibraryA("cabinet.dll"), "Extract");
    memset(&s, 0, sizeof s); s.what = 2 /* EXTRACT_EXTRACTFILES */; strcpy(s.to, D);
    hr = extract(&s, cab);
    CHECK(FAILED(hr) && s.error, "Extract %08lx", hr);
    UINT type = FILE_COMPRESSION_NTCAB;
    DWORD e = SetupDecompressOrCopyFileA(cab, full, &type);
    CHECK(e, "SetupDecompressOrCopyFile says success");
    e = SetupDecompressOrCopyFileA(cab, at("good"), &type);
    CHECK(!e && holds(at("good"), "packed"), "%lu", e);
    put(cab, b, cabinet(b, "good2", "packed"));
    memset(&s, 0, sizeof s); s.what = 2; strcpy(s.to, D);
    hr = extract(&s, cab);
    CHECK(!hr && holds(at("good2"), "packed"), "Extract %08lx", hr);

    for (int good = 0; good < 2; good++) {
        OFSTRUCT o;
        INT from = LZOpenFileA((char *)at("from"), &o, OF_READ), to = LZOpenFileA((char *)(good ? at("good") : full), &o, OF_CREATE);
        LONG n = LZCopy(from, to);
        CHECK(n == (good ? 9 : LZERROR_WRITE), "%d: LZCopy %ld", good, n);
        LZClose(from); LZClose(to);
    }
}

static void map(void)
{
    static char text[70000];
    const char *f = at("tt_direct");
    memset(text, 'x', sizeof text); text[65536] = 'y'; text[69999] = 'z';
    put(f, text, sizeof text);
    static const DWORD prot[] = { PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY };
    for (int i = 0; i < 3; i++) {
        DWORD old = 0;
        HANDLE h = CreateFileA(f, GENERIC_READ | (i == 1 ? GENERIC_WRITE : 0), 3, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE m = CreateFileMappingA(h, NULL, prot[i], 0, 0, NULL);
        const char *p = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(p && !memcmp(p, text, sizeof text), "%d: %p, %lu", i, p, GLE);
        if (p) CHECK(!VirtualProtect((void *)p, 1, PAGE_READWRITE, &old), "%d: what is written there would reach nobody", i);
        CHECK(!p || UnmapViewOfFile(p), "%lu", GLE);
        p = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 65536, 4464) : NULL;
        CHECK(p && p[0] == 'y' && p[4463] == 'z', "%d: from 64 KB on: %p, %lu", i, p, GLE);
        if (p) UnmapViewOfFile(p);
        if (i == 1) { p = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); CHECK(!p, "a view for writing that no write leaves"); }
        CloseHandle(m); CloseHandle(h);
    }
}

static const char *log_of(const char *what, const char *path)   /* the line as folder_during.so writes it: host paths */
{
    static char l[4][MAX_PATH + 8]; static int i;
    char *r = l[i++ & 3];
    snprintf(r, sizeof l[0], "%s %s\n", what, path + 2 /* Z: */);
    for (char *c = r; *c; c++) if (*c == '\\') *c = '/';
    return r;
}
static const char *moved(const char *from, const char *to, DWORD flags, BOOL *r)
{
    static char text[8192];
    char name[MAX_PATH], log[MAX_PATH + 2] = "Z:";
    DWORD n = 0, e;
    GetEnvironmentVariableA("TT_SYNC_LOG", name, sizeof name);
    strcat(log, name);
    HANDLE h = CreateFileA(log, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && SetEndOfFile(h), "%s: %lu", log, GLE);
    SetLastError(0);
    *r = MoveFileExA(from, to, flags); e = GetLastError();
    ReadFile(h, text, sizeof text - 1, &n, NULL);
    text[n] = 0;
    CloseHandle(h);
    SetLastError(e);
    return text;
}
static void through(void)
{
    char one[MAX_PATH], two[MAX_PATH], far_dir[MAX_PATH];
    const char *l, *a, *b; BOOL r;
    CHECK(GetEnvironmentVariableA("TT_SYNC_LOG", NULL, 0), "no log");
    strcpy(one, at("one")); strcpy(two, at("two")); strcpy(far_dir, in(O, "far"));
    CreateDirectoryA(one, NULL); CreateDirectoryA(two, NULL); CreateDirectoryA(far_dir, NULL);
    CreateDirectoryA(at("tt_badsync"), NULL); CreateDirectoryA(in(O, "tt_badsync"), NULL);
    put(in(one, "f"), "text", 4);

    l = moved(in(one, "f"), in(two, "f"), MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", two)); b = strstr(l, log_of("sync", one));
    CHECK(r && a && b, "%d, %lu:\n%s", r, GLE, l);
    l = moved(in(two, "f"), in(one, "f"), MOVEFILE_REPLACE_EXISTING, &r);
    CHECK(r && !strstr(l, "sync "), "a move without the flag waits for the disk: %d\n%s", r, l);

    CreateDirectoryA(in(one, "sub"), NULL);
    l = moved(in(one, "sub\\"), in(two, "sub\\"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && strstr(l, log_of("sync", two)) && strstr(l, log_of("sync", one)), "a folder given with a backslash at its end: %d, %lu:\n%s", r, GLE, l);

    l = moved(in(one, "f"), in(far_dir, "f"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    a = strstr(l, log_of("sync", in(far_dir, "f"))); b = strstr(l, log_of("sync", far_dir));
    const char *gone = strstr(l, log_of("unlink", in(one, "f"))), *c = strstr(l, log_of("sync", one));
    CHECK(r && a && b && gone && c && a < b && b < gone && gone < c, "%d, %lu: the copy, its folder, the source, its folder:\n%s", r, GLE, l);
    CHECK(holds(in(far_dir, "f"), "text") && GONE(in(one, "f")), "%lu", GLE);

    /* a folder the disk refuses */
    put(in(one, "f"), "text", 4);
    l = moved(in(one, "f"), in(in(O, "tt_badsync"), "f"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(!r && GLE == ERROR_IO_DEVICE && holds(in(one, "f"), "text") && GONE(in(in(O, "tt_badsync"), "f")), "%d, %lu:\n%s", r, GLE, l);
    l = moved(in(one, "f"), at("tt_badsync\\f"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(!r && GLE == ERROR_IO_DEVICE, "%d, %lu:\n%s", r, GLE, l);

    /* only the folder of the old name: the file is at its new one, that is no failure */
    char bad[MAX_PATH]; strcpy(bad, in(O, "tt_badsync"));
    put(in(at("tt_badsync"), "g"), "text", 4);
    l = moved(in(at("tt_badsync"), "g"), in(far_dir, "g"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(r && holds(in(far_dir, "g"), "text") && GONE(in(at("tt_badsync"), "g")), "%d, %lu:\n%s", r, GLE, l);
    put(in(at("tt_badsync"), "ro"), "text", 4); SetFileAttributesA(in(at("tt_badsync"), "ro"), FILE_ATTRIBUTE_READONLY);
    l = moved(in(at("tt_badsync"), "ro"), in(far_dir, "ro"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(r && holds(in(far_dir, "ro"), "text") && GONE(in(at("tt_badsync"), "ro")), "read-only: %d, %lu:\n%s", r, GLE, l);
    SetFileAttributesA(in(far_dir, "ro"), FILE_ATTRIBUTE_NORMAL);
    put(in(at("tt_badsync"), "g"), "text", 4);
    l = moved(in(at("tt_badsync"), "g"), in(one, "g"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && holds(in(one, "g"), "text") && strstr(l, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    /* a read-only file to a folder the disk refuses: no copy stays */
    SetFileAttributesA(in(one, "g"), FILE_ATTRIBUTE_READONLY);
    l = moved(in(one, "g"), in(bad, "g"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(!r && GLE == ERROR_IO_DEVICE && GetFileAttributesA(in(one, "g")) == FILE_ATTRIBUTE_READONLY && GONE(in(bad, "g")), "%d, %lu:\n%s", r, GLE, l);
    SetFileAttributesA(in(bad, "g"), FILE_ATTRIBUTE_NORMAL); SetFileAttributesA(in(one, "g"), FILE_ATTRIBUTE_NORMAL);
    /* inside one folder: that folder, once */
    l = moved(in(one, "g"), in(one, "h"), MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", one)); CHECK(r && a && !strstr(a + 1, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    char cwd[MAX_PATH]; GetCurrentDirectoryA(MAX_PATH, cwd); SetCurrentDirectoryA(one);   /* names without a folder */
    l = moved("h", "i", MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", one)); CHECK(r && a && !strstr(a + 1, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    l = moved("i", in(two, "i"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && strstr(l, log_of("sync", two)) && strstr(l, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    SetCurrentDirectoryA(cwd);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "copy", copy }, { "save", save }, { "map", map }, { "through", through } };
    int ran = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    snprintf(D, sizeof D, "Z:\\tmp\\ttfc-%lu", (unsigned long)GetCurrentProcessId());
    snprintf(O, sizeof O, "Z:\\dev\\shm\\ttfc-%lu", (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(D, NULL) && CreateDirectoryA(O, NULL), "%lu", GLE);
    for (int i = 0; i < 4; i++) if (argc == 2 && !strcmp(argv[1], t[i].name)) { t[i].f(); ran++; }
    CHECK(ran == 1, "which part?");
    for (int i = 0; i < 2; i++) {
        SHFILEOPSTRUCTA op = { NULL, FO_DELETE, in(i ? O : D, ""), NULL, FOF_NO_UI };
        ((char *)op.pFrom)[strlen(op.pFrom) - 1] = 0;
        SHFileOperationA(&op);
    }
    if (g_fail) printf("%d failed\n", g_fail);
    else printf("TEST_FILE_CLOSE_1440 OK\n");
    return g_fail != 0;
}
