/*
 * FindFirstFile, attributes by handle, DeleteFile, CopyFile, CopyFile2, ReplaceFile and MoveFile (batch FOLDERS). Started by folders.sh: PART FOLDER [OTHER_VOLUME].
 * Recorded on Windows 11 26100, x64 = x86: sweep117 fullprog.CopyFile2.* (the callbacks, a cancelled copy leaves no target), sweep113
 * volume.full.CopyFile.over_existing (a failed one neither), link.ReplaceFile.backup_open (1175, nothing changed) and volume.cross.* . Of the callback after
 * a cancel only the number is recorded, not that it is ERROR. From the documentation: streams, attributes and the callbacks of streams, MoveFile to another drive.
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
static void put_mb(const char *p, char c, int mb)
{
    static char b[1 << 20]; DWORD n; HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    memset(b, c, sizeof b);
    for (int i = 0; i < mb; i++) CHECK(WriteFile(f, b, sizeof b, &n, NULL) && n == sizeof b, "%s: %lu", p, GLE);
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

/* ---- F-T4: what a copy takes along, what it leaves alone */
static void copy_streams(void)
{
    put(at("a"), "data"); put(at("a:one"), "1"); put(at("a:Zone.Identifier"), "zone");
    CHECK(CopyFileA(at("a"), at("b"), TRUE), "%lu", GLE);
    HOLDS(at("b"), "data"); HOLDS(at("b:one"), "1"); HOLDS(at("b:Zone.Identifier"), "zone");
    HOLDS(at("a:one"), "1");
    /* over a file: its own streams go, as a file that is written anew loses them */
    put(at("c"), "old text, longer"); put(at("c:gone"), "g"); put(at("c:one"), "other");
    CHECK(CopyFileA(at("a"), at("c"), FALSE), "%lu", GLE);
    HOLDS(at("c"), "data"); HOLDS(at("c:one"), "1"); HOLDS(at("c:gone"), "(none)"); HOLDS(at("c:Zone.Identifier"), "zone");
    CHECK(!strcmp(list(D, "*"), " a b c"), "%s", list(D, "*"));
    /* the streams go with a delete of the copy */
    CHECK(DeleteFileA(at("c")), "%lu", GLE);
    put(at("c"), "new"); HOLDS(at("c:one"), "(none)");
    empty(D);
}
/* FOL-5: a copy that becomes a stream has no streams of its own */
static void copy_to_stream(void)
{
    WIN32_FIND_STREAM_DATA sd; WCHAR w[MAX_PATH]; char seen[256] = "";
    put(at("a"), "data"); put(at("a:one"), "1"); put(at("q"), "q");
    CHECK(CopyFileA(at("a"), at("q:x"), FALSE), "%lu", GLE);
    HOLDS(at("q:x"), "data"); HOLDS(at("q"), "q");
    MultiByteToWideChar(CP_ACP, 0, at("q"), -1, w, MAX_PATH);
    HANDLE h = FindFirstStreamW(w, FindStreamInfoStandard, &sd, 0);
    CHECK(h != INVALID_HANDLE_VALUE, "%lu", GLE);
    if (h != INVALID_HANDLE_VALUE) {
        do snprintf(seen + strlen(seen), sizeof seen - strlen(seen), " %ls", sd.cStreamName); while (FindNextStreamW(h, &sd));
        FindClose(h);
    }
    CHECK(!strcmp(seen, " ::$DATA :x:$DATA"), "%s", seen);
    /* nor has a device: the streams of the source change nothing */
    CHECK(CopyFileA(at("a"), "NUL", FALSE) == CopyFileA(at("q:x"), "NUL", FALSE), "%lu", GLE);
    empty(D);
}
/* FOL-38: 80 Chinese characters and an x are 241 of the 255 bytes a Linux name can have: no room for ":Zone.Identifier", but the file is copied, new and over an old one */
static void copy_long_name(void)
{
    WCHAR a[MAX_PATH], b[MAX_PATH]; DWORD n;
    put(at("a"), "data"); put(at("a:Zone.Identifier"), "zone");
    MultiByteToWideChar(CP_ACP, 0, at("a"), -1, a, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, at(""), -1, b, MAX_PATH);
    size_t l = wcslen(b);
    for (int i = 0; i < 80; i++) b[l++] = 0x4E2D;
    b[l++] = 'x'; b[l] = 0;
    for (int over = 0; over < 2; over++) {
        char got[16] = "";
        if (over) {
            HANDLE f = CreateFileW(b, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "old text", 8, &n, NULL), "%lu", GLE); CloseHandle(f);
        }
        CHECK(CopyFileW(a, b, FALSE) == 1, "over %d: %lu", over, GLE);
        HANDLE f = CreateFileW(b, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, got, 15, &n, NULL) && !strcmp(got, "data"), "over %d: \"%s\"", over, got); CloseHandle(f);
        DeleteFileW(b);
    }
    empty(D);
}
/* FOL-21: the source is a stream of the target, and stays whatever the call answers (what Windows does is not recorded: FOL-26) */
static void copy_own_stream(void)
{
    put(at("a"), "data"); put(at("a:s"), "stream");
    CopyFileA(at("a:s"), at("a"), FALSE);
    HOLDS(at("a:s"), "stream");
    /* longer base truncated to own stream length while keeping own stream intact */
    put(at("b"), "longer base contents"); put(at("b:s"), "short");
    CHECK(CopyFileA(at("b:s"), at("b"), FALSE) == 1, "%lu", GLE);
    HOLDS(at("b"), "short"); HOLDS(at("b:s"), "short");
    empty(D);
}
static HANDLE during = INVALID_HANDLE_VALUE;
static DWORD CALLBACK open_target(LARGE_INTEGER t, LARGE_INTEGER d, LARGE_INTEGER s, LARGE_INTEGER sd, DWORD n, DWORD why, HANDLE a, HANDLE b, void *p)
{
    (void)t; (void)d; (void)s; (void)sd; (void)n; (void)why; (void)a; (void)b; (void)p;
    if (during == INVALID_HANDLE_VALUE) during = CreateFileA(at("u"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    return PROGRESS_CONTINUE;
}
static void copy_keeps(void)
{
    /* everybody who has the target open, and its other names, see the copy */
    char b[64] = ""; DWORD n;
    put(at("a"), "new contents"); put(at("t"), "old");
    CHECK(CreateHardLinkA(at("t2"), at("t"), NULL), "%lu", GLE);
    CHECK(CopyFileA(at("a"), at("t"), FALSE), "%lu", GLE);
    HOLDS(at("t"), "new contents"); HOLDS(at("t2"), "new contents");
    put(at("u"), "old");
    HANDLE f = CreateFileA(at("u"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(CopyFileA(at("a"), at("u"), FALSE), "%lu", GLE);
    CHECK(ReadFile(f, b, 63, &n, NULL) && !strcmp(b, "new contents"), "\"%s\"", b);
    CloseHandle(f);
    /* it is the same file as before, also for who opens it while the copy runs (FOL-4) */
    BY_HANDLE_FILE_INFORMATION i1, i2;
    put(at("u"), "old");
    f = CreateFileA(at("u"), 0, 7, NULL, OPEN_EXISTING, 0, NULL); CHECK(GetFileInformationByHandle(f, &i1), "%lu", GLE); CloseHandle(f);
    Sleep(20);
    CHECK(CopyFileExA(at("a"), at("u"), open_target, NULL, NULL, 0), "%lu", GLE);
    memset(b, 0, sizeof b);
    CHECK(during != INVALID_HANDLE_VALUE && ReadFile(during, b, 63, &n, NULL) && !strcmp(b, "new contents"), "\"%s\"", b);
    CloseHandle(during);
    f = CreateFileA(at("u"), 0, 7, NULL, OPEN_EXISTING, 0, NULL); CHECK(GetFileInformationByHandle(f, &i2), "%lu", GLE); CloseHandle(f);
    CHECK(i1.nFileIndexLow == i2.nFileIndexLow && i1.nFileIndexHigh == i2.nFileIndexHigh, "another file id");
    CHECK(!CompareFileTime(&i1.ftCreationTime, &i2.ftCreationTime), "another creation time");
    /* attributes and last write time are the source's */
    FILETIME w, w2; ULARGE_INTEGER past = { .QuadPart = 132000000000000000ull };
    w.dwLowDateTime = past.LowPart; w.dwHighDateTime = past.HighPart;
    f = CreateFileA(at("a"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); SetFileTime(f, NULL, NULL, &w); CloseHandle(f);
    SetFileAttributesA(at("a"), FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    put(at("v"), "old");
    CHECK(CopyFileA(at("a"), at("v"), FALSE), "%lu", GLE);
    HOLDS(at("v"), "new contents");
    CHECK((GetFileAttributesA(at("v")) & 0x2027) == 0x2001, "%lx", (unsigned long)GetFileAttributesA(at("v")));
    f = CreateFileA(at("v"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); GetFileTime(f, NULL, NULL, &w2); CloseHandle(f);
    CHECK(!CompareFileTime(&w, &w2));
    CHECK(!CopyFileA(at("t"), at("v"), FALSE) && GetLastError() == ERROR_ACCESS_DENIED, "%lu", GLE);   /* read-only */
    HOLDS(at("v"), "new contents");
    empty(D);
}
/* what a program that watches the folder is told of a copy over a file: that this file changed, and no other name */
static void copy_watched(void)
{
    static DWORD buf[4096]; char seen[1024] = ""; DWORD n = 0;
    OVERLAPPED ov = { .hEvent = CreateEventA(NULL, FALSE, FALSE, NULL) };
    const DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
    put(at("a"), "new"); put(at("a:s"), "s"); put(at("t"), "old text");
    HANDLE d = CreateFileA(D, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, filter, NULL, &ov, NULL), "%lu", GLE);
    CHECK(CopyFileA(at("a"), at("t"), FALSE), "%lu", GLE);
    put(at("end"), "x");
    for (int done = 0; !done;) {
        if (WaitForSingleObject(ov.hEvent, 5000)) { CHECK(!"no event"); break; }
        GetOverlappedResult(d, &ov, &n, FALSE);
        for (FILE_NOTIFY_INFORMATION *i = (void *)buf; n; i = (void *)((char *)i + i->NextEntryOffset)) {
            char name[MAX_PATH] = ""; WideCharToMultiByte(CP_ACP, 0, i->FileName, (int)i->FileNameLength / 2, name, MAX_PATH - 1, NULL, NULL);
            if (!strcmp(name, "end")) { done = 1; break; }
            if (!strchr(name, ':')) snprintf(seen + strlen(seen), sizeof seen - strlen(seen), " %lu:%s", (unsigned long)i->Action, name);
            if (!i->NextEntryOffset) break;
        }
        if (!done) ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, filter, NULL, &ov, NULL);
    }
    CloseHandle(d); CloseHandle(ov.hEvent);
    CHECK(!strncmp(seen, " 3:t", 4), "%s", seen);
    for (char *p = seen; *p; p += 4) if (strncmp(p, " 3:t", 4)) { CHECK(!"another name or action", "%s", seen); break; }
    HOLDS(at("t"), "new");
    empty(D);
}
/* MoveFile to another file system (RH-21) with the streams (RH-47) */
static void move_far(void)
{
    put(at("a"), "far"); put(at("a:s"), "stream");
    CHECK(!MoveFileExA(at("a"), in(O, "a"), 0) && GetLastError() == ERROR_NOT_SAME_DEVICE, "%lu", GLE);
    CHECK(MoveFileA(at("a"), in(O, "a")), "%lu", GLE);
    HOLDS(in(O, "a"), "far"); HOLDS(in(O, "a:s"), "stream"); HOLDS(at("a"), "(none)");
    put(at("a"), "second");
    CHECK(!MoveFileA(at("a"), in(O, "a")), "over a file");
    HOLDS(at("a"), "second"); HOLDS(in(O, "a"), "far");
    CHECK(MoveFileExA(in(O, "a"), at("a"), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING), "%lu", GLE);
    HOLDS(at("a"), "far"); HOLDS(at("a:s"), "stream"); HOLDS(in(O, "a"), "(none)");
    SetFileAttributesA(at("a"), FILE_ATTRIBUTE_READONLY);   /* sweep113 volume.cross.MoveFileEx.COPY_ALLOWED.source_readonly */
    CHECK(MoveFileExA(at("a"), in(O, "r"), MOVEFILE_COPY_ALLOWED), "%lu", GLE);
    HOLDS(at("a"), "(none)"); HOLDS(in(O, "r"), "far");
    empty(D); empty(O);
}
/* DL2-14: the disk refuses the copy only when it is synced (folder_faults.c: names with "nosync"): the source stays */
static void move_unsynced(void)
{
    put(at("nosync"), "the only one"); SetFileAttributesA(at("nosync"), FILE_ATTRIBUTE_READONLY); put(at("b"), "data"); put(at("b:nosync"), "stream");
    CHECK(!MoveFileA(at("nosync"), in(O, "nosync")), "a copy that is not on the disk");
    HOLDS(at("nosync"), "the only one"); HOLDS(in(O, "nosync"), "(none)"); CHECK(GetFileAttributesA(at("nosync")) & 1);
    CHECK(!MoveFileA(at("b"), in(O, "b")), "a stream that is not on the disk");
    HOLDS(at("b"), "data"); HOLDS(at("b:nosync"), "stream"); HOLDS(in(O, "b"), "(none)");
    CHECK(CopyFileA(at("nosync"), in(O, "nosync"), TRUE), "%lu", GLE);   /* a copy alone does not wait for the disk */
    empty(D); empty(O);
}
/* A move deletes the source only when every part of it has arrived. folders.sh made ro\\a in a folder nobody may write to, the Linux file "n:s" and the link "null" to
 * /dev/null at the target, and at the source m with the stream m:s, whose file has no mark. The errors are not recorded: only what is left counts */
static void move_keeps(void)
{
    CHECK(MoveFileA(at("m"), in(O, "m")), "%lu", GLE);   /* FOL-20; first: a delete in this folder marks m */
    HOLDS(in(O, "m"), "data"); HOLDS(in(O, "m:s"), "kept"); HOLDS(at("m"), "(none)");
    DeleteFileA(in(O, "m"));
    put(at("a"), "data"); put(at("a:s"), "stream");   /* FOL-18: no stream can be made there */
    CHECK(!MoveFileExA(at("a"), in(O, "ro\\a"), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING), "without its stream");
    HOLDS(at("a"), "data"); HOLDS(at("a:s"), "stream");
    put(at("n"), "data"); put(at("n:s"), "stream");   /* FOL-19: somebody else's file has the name of the stream */
    CHECK(!MoveFileA(at("n"), in(O, "n")), "without its stream");
    HOLDS(at("n"), "data"); HOLDS(at("n:s"), "stream"); HOLDS(in(O, "n"), "(none)");
    put(at("d"), "data");   /* a device keeps nothing */
    CHECK(!MoveFileExA(at("d"), in(O, "null"), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING), "into a device");
    HOLDS(at("d"), "data");
    empty(D);
}
/* FOL-25: nobody can say whether a file has streams (folder_faults.c: no free descriptor to read this folder), marked or not: it stays */
static void move_unread(void)
{
    CHECK(!MoveFileA(at("a"), in(O, "a")), "without its stream");
    HOLDS(at("a"), "data"); HOLDS(at("a:s"), "kept"); HOLDS(in(O, "a"), "(none)");
    CHECK(!MoveFileA(at("b"), in(O, "b")), "without its stream");
    HOLDS(at("b"), "data"); HOLDS(at("b:s"), "kept"); HOLDS(in(O, "b"), "(none)");
}
/* a folder that may be written to but not read: a file without the mark moves all the same */
static void move_dropbox(void)
{
    CHECK(MoveFileA(at("a"), in(O, "a")), "%lu", GLE);
    HOLDS(in(O, "a"), "data"); HOLDS(at("a"), "(none)");
    empty(O);
}
/* FOL-22: D is a folder of the prefix that is a link to a folder of the host: the Linux files "c:2024", "d:2024", "m:2024" there are nobody's streams (folders.sh
 * looks after them), c:s is one. */
static void host_link(void)
{
    put(at("new"), "new");
    CHECK(CopyFileA(at("new"), at("c"), FALSE), "%lu", GLE);
    HOLDS(at("c"), "new"); HOLDS(at("c:2024"), "linux"); HOLDS(at("c:s"), "(none)");
    CHECK(DeleteFileA(at("d")), "%lu", GLE);
    CHECK(MoveFileExA(at("new"), at("m"), MOVEFILE_REPLACE_EXISTING), "%lu", GLE);
    HOLDS(at("m"), "new"); HOLDS(at("m:2024"), "linux");
}
/* FOL-32: folders.sh looks what became of "d:2024" in both folders */
static void drive_link(void)
{
    CHECK(DeleteFileA(at("d")), "%lu", GLE);
    CHECK(DeleteFileA(in(O, "d")), "%lu", GLE);
}
/* FOL-8: a source that nobody can delete (folders.sh: its folder is not writable) keeps its attributes. The answer is not recorded (FOL-9) */
static void move_stuck(void)
{
    const DWORD before = GetFileAttributesA(at("a"));
    CHECK((before & 7) == 7, "%lx", (unsigned long)before);
    MoveFileExA(at("a"), in(O, "stuck"), MOVEFILE_COPY_ALLOWED);
    HOLDS(at("a"), "stuck");
    CHECK(GetFileAttributesA(at("a")) == before, "%lx, before %lx", (unsigned long)GetFileAttributesA(at("a")), (unsigned long)before);
    empty(O);
}

/* ---- F-T4: a copy that fails (folders.sh: no file may be larger than 4 MB) leaves no target, also where one was: sweep113 volume.full.CopyFile.over_existing */
static void copy_fails(void)
{
    /* FOL-23: unless the source is a stream of it (folders.sh made e:big, 5 MB): the source stays */
    put(at("e"), "file"); put(at("e:s"), "stream");
    CHECK(!CopyFileA(at("e:big"), at("e"), FALSE), "the copy of 5 MB");
    CHECK(GetFileAttributesA(at("e:big")) != INVALID_FILE_ATTRIBUTES, "%lu", GLE); HOLDS(at("e:s"), "stream");
    CHECK(DeleteFileA(at("e")), "%lu", GLE);
    put(at("t"), "old target"); put(at("t:s"), "its stream");
    CHECK(!CopyFileA(at("big5"), at("t"), FALSE), "the copy of 5 MB");
    HOLDS(at("t"), "(none)"); HOLDS(at("t:s"), "(none)");
    CHECK(!CopyFileA(at("big5"), at("new"), FALSE)); HOLDS(at("new"), "(none)");
    CHECK(!strcmp(list(D, "*"), " big5"), "%s", list(D, "*"));
    empty(D);
}

/* ---- F-T4: CopyFile2 tells its progress */
static int cb_n, cb_act, cb_at; static char cb_seen[256];
static COPYFILE2_MESSAGE_ACTION CALLBACK cb2(const COPYFILE2_MESSAGE *m, void *ctx)
{
    CHECK(ctx == &cb_n);
    cb_n++;
    snprintf(cb_seen + strlen(cb_seen), sizeof cb_seen - strlen(cb_seen), "%d", (int)m->Type);
    if (m->Type == COPYFILE2_CALLBACK_CHUNK_FINISHED)
        CHECK(m->Info.ChunkFinished.dwStreamNumber && m->Info.ChunkFinished.uliStreamBytesTransferred.QuadPart == m->Info.ChunkFinished.uliStreamSize.QuadPart &&
              m->Info.ChunkFinished.uliTotalBytesTransferred.QuadPart <= m->Info.ChunkFinished.uliTotalFileSize.QuadPart && m->Info.ChunkFinished.hSourceFile);
    return (int)m->Type == cb_at ? cb_act : COPYFILE2_PROGRESS_CONTINUE;
}
static void copy2(void)
{
    static const struct { int at, act; const char *seen; LONG hr; BOOL there; } T[] = {
        { 0, 0, "3124", 0, TRUE },
        { COPYFILE2_CALLBACK_STREAM_STARTED, COPYFILE2_PROGRESS_CANCEL, "36", (LONG)0x800704D3, FALSE },
        { COPYFILE2_CALLBACK_CHUNK_STARTED, COPYFILE2_PROGRESS_CANCEL, "316", (LONG)0x800704D3, FALSE },
        { COPYFILE2_CALLBACK_CHUNK_FINISHED, COPYFILE2_PROGRESS_CANCEL, "3126", (LONG)0x800704D3, FALSE },
        { COPYFILE2_CALLBACK_STREAM_FINISHED, COPYFILE2_PROGRESS_CANCEL, "3124", (LONG)0x800704D3, FALSE },
        { COPYFILE2_CALLBACK_STREAM_STARTED, COPYFILE2_PROGRESS_QUIET, "3", 0, TRUE },
    };
    put_mb(at("m"), 'm', 1);
    for (unsigned i = 0; i < 2 * sizeof T / sizeof *T; i++) {
        const int over = i & 1; i /= 2;
        COPYFILE2_EXTENDED_PARAMETERS ep = { sizeof ep, 0, NULL, cb2, &cb_n };
        WCHAR a[MAX_PATH], b[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, at("m"), -1, a, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, at("t"), -1, b, MAX_PATH);
        DeleteFileA(at("t")); if (over) put(at("t"), "old");
        cb_n = 0; cb_seen[0] = 0; cb_at = T[i].at; cb_act = T[i].act;
        LONG hr = CopyFile2(a, b, &ep);
        CHECK(hr == T[i].hr && !strcmp(cb_seen, T[i].seen), "row %u over %d: %08lx %s", i, over, (unsigned long)hr, cb_seen);
        CHECK((GetFileAttributesA(at("t")) != INVALID_FILE_ATTRIBUTES) == T[i].there, "row %u over %d", i, over);
        i = i * 2 + (unsigned)over;
    }
    empty(D);
}

/* A stream mark survives a commit: DeleteFile finds the streams that stay under the name (it no longer reads the folder for them) */
static void commit_over_streams(void)
{
    HMODULE k = LoadLibraryA("ktmw32.dll");
    HANDLE (WINAPI *create)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(k, "CreateTransaction");
    BOOL (WINAPI *commit)(HANDLE) = (void *)GetProcAddress(k, "CommitTransaction");
    BOOL (WINAPI *move)(LPCSTR, LPCSTR, void *, void *, DWORD, HANDLE) = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "MoveFileTransactedA");
    put(at("x1"), "old"); put(at("x1:s"), "stream"); put(at("x2"), "new"); put(at("x3"), "");
    CHECK(DeleteFileA(at("x3")), "%lu", GLE);   /* the folder is read here, if ever */
    HANDLE tx = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(move(at("x2"), at("x1"), NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx) && commit(tx), "%lu", GLE);
    CloseHandle(tx);
    HOLDS(at("x1"), "new");
    CHECK(DeleteFileA(at("x1")), "%lu", GLE);
    put(at("x1"), "other"); HOLDS(at("x1:s"), "(none)");
    DeleteFileA(at("x1"));
}
/* ---- F-T4: ReplaceFile */
/* a stream that finds no name is told, not left out: a move would delete the source */
static void long_stream(void)
{
    char s[300] = "l1:", t[300] = "l2:";
    memset(s + 3, 'n', 240); memset(t + 3, 'n', 240);
    put(at("l1"), "data"); put(at(s), "stream"); put(at("l2"), "old");
    HOLDS(at(s), "stream");
    if (CopyFileA(at("l1"), at("l2"), FALSE)) { HOLDS(at("l2"), "data"); HOLDS(at(t), "stream"); }
    else HOLDS(at("l2"), "(none)");
}
static void replace(void)
{
    long_stream();
    put(at("t"), "old"); put(at("n"), "new"); put(at("bak"), "older");
    SetFileAttributesA(at("t"), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    HANDLE f = CreateFileA(at("bak"), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(!ReplaceFileA(at("t"), at("n"), at("bak"), 0, NULL, NULL) && GetLastError() == ERROR_UNABLE_TO_REMOVE_REPLACED, "open backup: %lu", GLE);
    HOLDS(at("t"), "old"); HOLDS(at("n"), "new"); HOLDS(at("bak"), "older");
    CloseHandle(f);
    SetFileAttributesA(at("bak"), FILE_ATTRIBUTE_READONLY);
    CHECK(!ReplaceFileA(at("t"), at("n"), at("bak"), 0, NULL, NULL) && GetLastError() == ERROR_UNABLE_TO_REMOVE_REPLACED, "read-only backup: %lu", GLE);
    HOLDS(at("t"), "old"); HOLDS(at("n"), "new"); HOLDS(at("bak"), "older");
    SetFileAttributesA(at("bak"), FILE_ATTRIBUTE_NORMAL);
    CHECK(ReplaceFileA(at("t"), at("n"), at("bak"), 0, NULL, NULL), "%lu", GLE);
    HOLDS(at("t"), "new"); HOLDS(at("n"), "(none)"); HOLDS(at("bak"), "old");
    CHECK((GetFileAttributesA(at("t")) & 0x2002) == 0x2002, "attributes %lx", (unsigned long)GetFileAttributesA(at("t")));
    empty(D);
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

/* ---- R3: folder reads of 51 deletes. folders.sh counts and made d0 to d49 and old, old:s and the read-only other, other:s without the mark of the file */
static void deletes(void)
{
    char n[16];
    CHECK(DeleteFileA(at("old")), "%lu", GLE);
    HOLDS(at("old:s"), "(none)"); HOLDS(at("other:s"), "kept");
    for (int i = 0; i < 50; i++) { snprintf(n, sizeof n, "d%d", i); CHECK(DeleteFileA(at(n)), "%lu", GLE); }
}
/* after the first delete of the process in this folder, which is when the folder is read: a file, its new stream, and what is left for the next file of the name */
static void stream_goes(const char *leaf, DWORD attrs)
{
    char s[32]; snprintf(s, sizeof s, "%s:s", leaf);
    put(at("first"), ""); CHECK(DeleteFileA(at("first")), "%lu", GLE);
    if (attrs) { put(at(leaf), "file"); SetFileAttributesA(at(leaf), attrs); }
    put(at(s), "stream"); HOLDS(at(s), "stream");
    if (attrs) CHECK((GetFileAttributesA(at(leaf)) & 1) == (attrs & 1), "%lx", (unsigned long)GetFileAttributesA(at(leaf)));
    if (attrs & 1) SetFileAttributesA(at(leaf), FILE_ATTRIBUTE_NORMAL);
    CHECK(DeleteFileA(at(leaf)), "%lu", GLE);
    put(at(leaf), "next"); HOLDS(at(s), "(none)");
    DeleteFileA(at(leaf));
}
static void marks(void)
{
    stream_goes("ro", FILE_ATTRIBUTE_READONLY);   /* FOL-6: the mark needs write permission */
    stream_goes("link", 0);                       /* folders.sh: a symbolic link, which can have no mark */
    commit_over_streams();
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) return 2;
    D = argv[2]; O = argc > 3 ? argv[3] : NULL;
    if (!strcmp(argv[1], "find")) find();
    else if (!strcmp(argv[1], "threads")) threads();
    else if (!strcmp(argv[1], "attrs")) handle_attrs();
    else if (!strcmp(argv[1], "deletes")) deletes();
    else if (!strcmp(argv[1], "marks")) marks();
    else if (!strcmp(argv[1], "nomarks")) stream_goes("x", FILE_ATTRIBUTE_NORMAL);   /* FOL-7: a file system without attributes (folder_faults.c) */
    else if (!strcmp(argv[1], "copy")) { copy_streams(); copy_to_stream(); copy_own_stream(); copy_long_name(); copy_keeps(); copy_watched(); }
    else if (!strcmp(argv[1], "fails")) copy_fails();
    else if (!strcmp(argv[1], "copy2")) copy2();
    else if (!strcmp(argv[1], "replace")) replace();
    else if (!strcmp(argv[1], "move")) move_far();
    else if (!strcmp(argv[1], "unsynced")) move_unsynced();
    else if (!strcmp(argv[1], "stuck")) move_stuck();
    else if (!strcmp(argv[1], "keeps")) move_keeps();
    else if (!strcmp(argv[1], "unread")) move_unread();
    else if (!strcmp(argv[1], "dropbox")) move_dropbox();
    else if (!strcmp(argv[1], "hostlink")) host_link();
    else if (!strcmp(argv[1], "drivelink")) drive_link();
    else return 2;
    if (g_fail) { printf("%s: %d failed\n", argv[1], g_fail); return 1; }
    printf("part %s ok\n", argv[1]);
    return 0;
}
