/*
 * Folder watches, named sections, events and pipes when the host's limits or folders are not the usual ones, and what ended programs
 * leave behind (batch ENV-RUNDIR). Started by env_rundir_1440.sh: PART [FOLDER]. No Windows recording: lost changes, crashes, leaks. That a
 * request ends with success and 0 bytes when changes were lost is documented (ReadDirectoryChangesW) and recorded (sweep117).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define MB (1024 * 1024)
static const char *D;

static const char *fmt(const char *f, ...)
{
    static char b[16][600]; static int i;
    char *r = b[i++ & 15];
    va_list a; va_start(a, f); vsnprintf(r, 600, f, a); va_end(a);
    return r;
}
/* itself with ARGS; it says on an inherited event that it is ready, or ends */
static HANDLE start(const char *args)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ready = CreateEventA(&sa, TRUE, FALSE, NULL);
    char exe[MAX_PATH], cmd[1200];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s %lu", exe, args, (unsigned long)(ULONG_PTR)ready);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %s: %lu", args, GLE); exit(1); }
    HANDLE w[2] = { ready, pi.hProcess };
    CHECK(WaitForMultipleObjects(2, w, FALSE, 20000) <= 1, "%s", args);
    CloseHandle(ready); CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD ended(HANDLE p)
{
    DWORD c = 0xDEAD;
    CHECK(WaitForSingleObject(p, 20000) == 0);
    GetExitCodeProcess(p, &c); CloseHandle(p);
    return c;
}
static DWORD run(const char *args) { return ended(start(args)); }
static void end_now(HANDLE p) { TerminateProcess(p, 9); ended(p); }

/* ---- what ended programs leave behind */
static void hold(const char *tag)
{
    HANDLE h[9]; int n = 0;
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD l = sizeof sid;
    h[n++] = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, fmt("EnvS1%s", tag));
    h[n++] = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4 * MB, fmt("EnvS2%s", tag));
    h[n++] = CreateEventA(NULL, TRUE, TRUE, fmt("EnvE%s", tag));
    h[n++] = CreateMutexA(NULL, FALSE, fmt("EnvM%s", tag));
    h[n++] = CreateSemaphoreA(NULL, 1, 9, fmt("EnvC%s", tag));
    h[n++] = CreateWaitableTimerA(NULL, TRUE, fmt("EnvT%s", tag));
    HANDLE bd = CreateBoundaryDescriptorA(fmt("EnvB%s", tag), 0);
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid, &l) && AddSIDToBoundaryDescriptor(&bd, sid));
    h[n++] = CreatePrivateNamespaceA(NULL, bd, fmt("EnvA%s", tag));
    HANDLE p = CreateNamedPipeA(fmt("\\\\.\\pipe\\Env%s", tag), PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL);
    CHECK(p != INVALID_HANDLE_VALUE, "%s: %lu", tag, GLE);
    for (int i = 0; i < n; i++) CHECK(h[i], "%s, name %d", tag, i);
    for (int i = 0; i < 2; i++) {
        char *v = MapViewOfFile(h[i], FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v != NULL, "%lu", GLE);
        if (v) { strcpy(v, tag); UnmapViewOfFile(v); }
    }
}
static void alive(const char *tag)   /* the names somebody holds */
{
    HANDLE h;
    for (int i = 1; i <= 2; i++) {
        h = OpenFileMappingA(FILE_MAP_READ, FALSE, fmt("EnvS%d%s", i, tag));
        CHECK(h, "%s: section %d: %lu", tag, i, GLE);
        const char *v = h ? MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(v && !strcmp(v, tag), "%s: section %d", tag, i);
        if (v) UnmapViewOfFile(v);
        CloseHandle(h);
    }
#define ALIVE(o) h = o; CHECK(h, "%s: %lu", tag, GLE); CloseHandle(h)
    ALIVE(OpenEventA(SYNCHRONIZE, FALSE, fmt("EnvE%s", tag)));
    ALIVE(OpenMutexA(SYNCHRONIZE, FALSE, fmt("EnvM%s", tag)));
    ALIVE(OpenSemaphoreA(SYNCHRONIZE, FALSE, fmt("EnvC%s", tag)));
    ALIVE(OpenWaitableTimerA(SYNCHRONIZE, FALSE, fmt("EnvT%s", tag)));
    CHECK(WaitNamedPipeA(fmt("\\\\.\\pipe\\Env%s", tag), 1000), "%s: %lu", tag, GLE);
}
static int files(const char *dirs, const char *mask, const char *part)   /* files of D\DIRS that have PART in their name */
{
    WIN32_FIND_DATAA d, f; int n = 0;
    HANDLE h = FindFirstFileA(fmt("%s\\%s", D, dirs), &d);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        HANDLE k = FindFirstFileA(fmt("%s\\%s\\%s", D, d.cFileName, mask), &f);
        if (k == INVALID_HANDLE_VALUE) continue;
        do if (strstr(f.cFileName, part)) n++; while (FindNextFileA(k, &f));
        FindClose(k);
    } while (FindNextFileA(h, &d));
    FindClose(h);
    return n;
}
static void left(void)
{
    hold("Mine");
    HANDLE live = start("hold Live"), killed = start("hold Kill");
    end_now(killed);
    CHECK(files("titania-*", "*", "Kill") == 6 && files("titania-*", "*", "Live") == 6, "%d %d", files("titania-*", "*", "Kill"), files("titania-*", "*", "Live"));
    CHECK(run("holdend Exit") == 7);
    CHECK(files("titania-*", "*", "Exit") == 6, "%d", files("titania-*", "*", "Exit"));
    HANDLE next = start("hold Next");   /* the next program that has names and a pipe */
    CHECK(!files("titania-*", "*", "Kill"), "%d files of a killed program", files("titania-*", "*", "Kill"));
    CHECK(!files("titania-*", "*", "Exit"), "%d files of an ended program", files("titania-*", "*", "Exit"));
    CHECK(files("titania-*", "n.*", "n.") == 3, "%d namespaces", files("titania-*", "n.*", "n."));
    CHECK(files("titania-pipes", "*.ns", ".ns") == 3, "%d pipes", files("titania-pipes", "*.ns", ".ns"));
    /* what somebody holds stays, also for a program that comes now */
    const char *tags[] = { "Mine", "Live", "Next" };
    for (int i = 0; i < 3; i++) { alive(tags[i]); CHECK(run(fmt("alive %s", tags[i])) == 0, "%s", tags[i]); }
    /* and a name that was left can be made again, as another kind of object too */
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, "EnvS1Kill");
    CHECK(e && GetLastError() == 0, "%lu", GLE);
    end_now(live); end_now(next);
}

/* ---- sections and the room in the folder */
static DWORD fill(const char *name, DWORD size)   /* writes all of an open section, 0: as large as it should be */
{
    HANDLE h = OpenFileMappingA(FILE_MAP_WRITE, FALSE, name);
    char *v = h ? MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    MEMORY_BASIC_INFORMATION m;
    if (!v) return GetLastError();
    if (!VirtualQuery(v, &m, sizeof m) || m.RegionSize != size) return 1000;
    for (DWORD o = 0; o < size; o += 4096) v[o] = (char)(o >> 12 | 1);
    return 0;
}
static void filled(HANDLE h, DWORD size)
{
    const char *v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0);
    CHECK(v, "%lu", GLE);
    for (DWORD o = 0; v && o < size; o += 4096) if (v[o] != (char)(o >> 12 | 1)) { CHECK(0, "at %lu", (unsigned long)o); break; }
    if (v) UnmapViewOfFile(v);
}
static void room(void)   /* FOLDER has 16 MB */
{
    HANDLE big = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 24 * MB, "EnvBig"), small[20], h;
    CHECK(big, "%lu", GLE);
    DWORD c = run(fmt("fill EnvBig %d", 24 * MB));
    CHECK(c == 0, "24 MB: %lx", (unsigned long)c);
    filled(big, 24 * MB);
    if (c) return;   /* (nothing below works then) */
    for (int i = 0; i < 20; i++) {
        small[i] = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, MB, fmt("EnvSmall%d", i));
        CHECK(small[i] && fill(fmt("EnvSmall%d", i), MB) == 0, "%d: %lu", i, GLE);
    }
    CHECK((c = run(fmt("fill EnvSmall19 %d", MB))) == 0, "%lx", (unsigned long)c);
    for (int i = 0; i < 20; i++) { filled(small[i], MB); CloseHandle(small[i]); }
    /* reserved only */
    h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 24 * MB, "EnvReserve");
    char *v = h ? MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(v && VirtualAlloc(v, 24 * MB, MEM_COMMIT, PAGE_READWRITE), "%lu", GLE);
    if (v) { memset(v, 1, 24 * MB); UnmapViewOfFile(v); }
    CloseHandle(h);
    /* the descriptor of a large one counts, as that of a small one */
    SECURITY_DESCRIPTOR sd; ACL none; SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    InitializeAcl(&none, sizeof none, ACL_REVISION); InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &none, FALSE);
    for (int i = 0; i < 2; i++) {
        h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, i ? 2 * MB : 4096, i ? "EnvDeny2" : "EnvDeny1");
        CHECK(h, "%lu", GLE);
        CHECK((c = run(fmt("fill EnvDeny%d 0", i + 1))) == ERROR_ACCESS_DENIED, "%lu", (unsigned long)c);
        CloseHandle(h);
    }
    /* the list of holders is full of processes that were killed: the next holder is found all the same */
    WIN32_FIND_DATAA d; ULONGLONG slot[508]; DWORD n;
    HANDLE k = FindFirstFileA(fmt("%s\\titania-*", D), &d), f = INVALID_HANDLE_VALUE;
    do f = CreateFileA(fmt("%s\\%s\\s.EnvBig", D, d.cFileName), GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); while (f == INVALID_HANDLE_VALUE && FindNextFileA(k, &d));
    FindClose(k);
    CHECK(SetFilePointer(f, 32, NULL, FILE_BEGIN) == 32 && ReadFile(f, slot, sizeof slot, &n, NULL) && n == sizeof slot, "%lu", GLE);
    int used = 0;
    for (int i = 0; i < 508; i++) if (slot[i]) used++; else slot[i] = 0x7FFFFFF0ull << 32 | 5;
    CHECK(used == 2, "%d holders", used);   /* we, and the program above, which ended without closing it */
    CHECK(SetFilePointer(f, 32, NULL, FILE_BEGIN) == 32 && WriteFile(f, slot, sizeof slot, &n, NULL), "%lu", GLE);
    CloseHandle(f);
    HANDLE keeper = start("keep EnvBig");
    CloseHandle(big);
    CHECK((c = run(fmt("fill EnvBig %d", 24 * MB))) == 0, "%lx", (unsigned long)c);
    end_now(keeper);
}
static DWORD call_it(HANDLE h, BOOL write)
{
    static const BYTE code[] = { 0xB8, 42, 0, 0, 0, 0xC3 };
    BYTE *v = MapViewOfFile(h, FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 0);
    if (!v) return 1000 + GetLastError();
    if (write) memcpy(v, code, sizeof code);
    return ((int (*)(void))v)() == 42 ? 0 : 1;
}
static void noexec(void)   /* FOLDER lets nothing be executed */
{
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, "EnvCode");
    DWORD c = h ? call_it(h, TRUE) : GetLastError();
    CHECK(c == 0, "%lu", (unsigned long)c);
    CHECK((c = run("call EnvCode")) == 0, "%lu", (unsigned long)c);
}
/* makes and closes one name again and again, as another program does: a creator never hears that the name is not there */
static DWORD spin(const char *name, const char *file)
{
    HANDLE f = INVALID_HANDLE_VALUE;
    DWORD bad = 0, first = 0, calls = 0;
    if (file[0] != '-') f = CreateFileA(file, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL);
    for (ULONGLONG end = GetTickCount64() + 1000; GetTickCount64() < end; calls++) {
        HANDLE h = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 2 * MB, name);
        if (!h && !bad++) first = GetLastError();
        CloseHandle(h);
    }
    if (bad) printf("%lu of %lu calls failed: %lu\n", (unsigned long)bad, (unsigned long)calls, (unsigned long)first);
    fflush(stdout);
    return bad != 0;
}
static void race(const char *file)
{
    HANDLE other = start(fmt("spin EnvRace %s", file));
    CHECK(spin("EnvRace", file) == 0, "%s", file);
    CHECK(ended(other) == 0, "%s", file);
}
static void touch(const char *p, DWORD how, const char *text)
{
    DWORD n; HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, how, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", p, GLE);
    if (text) WriteFile(f, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(f);
}
static void far_away(void)   /* another container opens it, until FOLDER\end is there */
{
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 2 * MB, "EnvFar");
    CHECK(h, "%lu", GLE);
    touch(fmt("%s\\begin", D), CREATE_NEW, NULL);
    for (int i = 0; i < 2000 && GetFileAttributesA(fmt("%s\\end", D)) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    filled(h, 2 * MB);
}

/* ---- folder watches */
static BYTE *buf; static const DWORD bufsize = 8 * MB;
static int tops, subs, *seen, nseen, told;
static void ask(HANDLE h, OVERLAPPED *o, BOOL subtree, DWORD filter, void *b, DWORD size)
{
    ResetEvent(o->hEvent);
    CHECK(ReadDirectoryChangesW(h, b, size, subtree, filter, NULL, o, NULL), "%lu", GLE);
}
static HANDLE folder(const char *p, OVERLAPPED *o)
{
    HANDLE h = CreateFileA(p, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s: %lu", p, GLE);
    memset(o, 0, sizeof *o); o->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    return h;
}
/* takes what is reported until nothing comes for ms, or (first) until it is enough */
static void take(HANDLE h, OVERLAPPED *o, DWORD ms, BOOL first)
{
    DWORD n;
    while (WaitForSingleObject(o->hEvent, ms) == 0) {
        CHECK(GetOverlappedResult(h, o, &n, FALSE), "%lu", GLE);
        if (!n) told++;
        for (BYTE *p = buf; n; p += *(DWORD *)p) {
            FILE_NOTIFY_INFORMATION *i = (void *)p;
            int t = -1, s = -1; char a[64];
            a[WideCharToMultiByte(CP_ACP, 0, i->FileName, (int)i->FileNameLength / 2, a, 63, NULL, NULL)] = 0;
            if (sscanf(a, "t%d\\s%d\\", &t, &s) == 2 && t < tops && s < subs && !seen[t * subs + s]++) nseen++;
            if (!i->NextEntryOffset) break;
        }
        ask(h, o, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, buf, bufsize);
        if (first && (told || nseen == tops * subs)) return;
    }
}
static void lost(void)   /* FOLDER\tN\sN: more folders than can be watched */
{
    OVERLAPPED o; HANDLE h = folder(D, &o);
    seen = calloc((size_t)(tops * subs), sizeof *seen);
    ask(h, &o, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, buf, bufsize);
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < tops * subs; i++) {
            const char *p = fmt("%s\\t%d\\s%d\\f.txt", D, i / subs, i % subs);
            if (!round) touch(p, CREATE_NEW, "a"); else CHECK(DeleteFileA(p), "%s: %lu", p, GLE);
        }
        take(h, &o, 3000, TRUE);
        CHECK(told || nseen == tops * subs, "round %d: %d of %d changes reported, and not a word about the others", round, nseen, tops * subs);
        if (round) break;
        take(h, &o, 500, FALSE);   /* (the rest of these) */
        /* no change of a name, no notice: a program would list the tree again and again */
        told = nseen = 0; memset(seen, 0, (size_t)(tops * subs) * sizeof *seen);
        for (int i = 0; i < subs; i++) touch(fmt("%s\\t0\\s%d\\f.txt", D, i), OPEN_EXISTING, "other");
        for (int i = 0; i < subs; i++) touch(fmt("%s\\t%d\\s%d\\f.txt", D, tops - 1, i), OPEN_EXISTING, "other");
        take(h, &o, 600, FALSE);
        CHECK(!told && !nseen, "%d notices, %d changes without a reason", told, nseen);
    }
    CancelIo(h); CloseHandle(h);
}
static void notify(void)   /* the same tree, FindFirstChangeNotification */
{
    HANDLE h = FindFirstChangeNotificationA(D, TRUE, FILE_NOTIFY_CHANGE_LAST_WRITE);
    for (int i = 0; i < tops * subs; i++) {
        CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT, "folder %d", i);
        touch(fmt("%s\\t%d\\s%d\\g.txt", D, i / subs, i % subs), OPEN_EXISTING, "other");
        CHECK(WaitForSingleObject(h, 3000) == 0, "folder %d", i);
        Sleep(i ? 0 : 1);
        do FindNextChangeNotification(h); while (WaitForSingleObject(h, 150) == 0);   /* (one write is several changes) */
    }
    FindCloseChangeNotification(h);
}
static const char *got(HANDLE h, OVERLAPPED *o, BYTE *b, DWORD ms)   /* " action:name" of each change */
{
    static char r[4000]; DWORD n = 0; size_t l = 0;
    r[0] = 0;
    if (WaitForSingleObject(o->hEvent, ms)) return "nothing";
    CHECK(GetOverlappedResult(h, o, &n, FALSE), "%lu", GLE);
    if (!n) return "0 bytes";
    for (BYTE *p = b;; p += *(DWORD *)p) {
        FILE_NOTIFY_INFORMATION *i = (void *)p;
        l += (size_t)snprintf(r + l, sizeof r - l, " %lu:%.*ls", (unsigned long)i->Action, (int)i->FileNameLength / 2, i->FileName);
        if (!i->NextEntryOffset) return r;
    }
}
static void unread(void)   /* the call does not read the folders that are not watched: a large tree takes seconds (env_rundir_1440.sh looks) */
{
    OVERLAPPED o; HANDLE h = folder(D, &o);
    ask(h, &o, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, buf, bufsize);
    CancelIo(h); CloseHandle(h);
}
static void proc(void)   /* FOLDER\p is the kernel's /proc, which is another one at each look */
{
    static BYTE b[4096]; OVERLAPPED o; HANDLE h = folder(D, &o);
    ask(h, &o, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, b, sizeof b);
    const char *g = got(h, &o, b, 3000);   /* the first look: what came since the call is not known */
    CHECK(!strcmp(g, "0 bytes"), "%s", g);
    ask(h, &o, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, b, sizeof b);
    g = got(h, &o, b, 1000);
    CHECK(!strcmp(g, "nothing"), "%s without a change", g);
    CancelIo(h); CloseHandle(h);
}
#define NOTES 300
#define READS 40
static void many(void)   /* 256 descriptors at most */
{
    static HANDLE n[NOTES], r[READS]; static OVERLAPPED o[READS + 1]; static DWORD b[READS + 1][512];
    int bad = 0;
    DWORD first = 0;
    for (int i = 0; i < 30; i++) { CreateDirectoryA(fmt("%s\\d%d", D, i), NULL); touch(fmt("%s\\d%d\\f.txt", D, i), CREATE_NEW, "a"); }
    for (int i = 0; i < NOTES; i++) {
        n[i] = FindFirstChangeNotificationA(fmt("%s\\d%d", D, i % 30), FALSE, i / 30 & 1 ? FILE_NOTIFY_CHANGE_LAST_WRITE : FILE_NOTIFY_CHANGE_FILE_NAME);
        if (n[i] == INVALID_HANDLE_VALUE && !bad++) first = GetLastError();
    }
    CHECK(!bad, "%d of %d watches failed: %lu", bad, NOTES, (unsigned long)first);
    if (bad) return;
    /* each has its own folder and filter, also after others of the folder went */
    for (int round = 0; round < 2; round++) {
        touch(fmt("%s\\d0\\f.txt", D), OPEN_EXISTING, "b");
        CHECK(WaitForSingleObject(n[30], 3000) == 0, "round %d", round);
        for (int i = 0; i < NOTES; i++) {
            const BOOL told_now = i % 30 == 0 && (i / 30 & 1);
            if (n[i]) CHECK(WaitForSingleObject(n[i], told_now ? 3000 : 0) == (told_now ? 0u : (DWORD)WAIT_TIMEOUT), "round %d, watch %d", round, i);
        }
        if (round) break;
        for (int i = 90; i < NOTES; i += 30) { FindCloseChangeNotification(n[i]); n[i] = NULL; }
        Sleep(50);
        FindNextChangeNotification(n[30]); FindNextChangeNotification(n[30]);
        CHECK(WaitForSingleObject(n[30], 100) == WAIT_TIMEOUT);
    }
    /* the pairs of a rename */
    for (int i = 0; i < READS; i++) { r[i] = folder(fmt("%s\\d2", D), &o[i]); ask(r[i], &o[i], i & 1, i % 4 < 2 ? FILE_NOTIFY_CHANGE_FILE_NAME : FILE_NOTIFY_CHANGE_DIR_NAME, b[i], sizeof b[i]); }
    CHECK(MoveFileA(fmt("%s\\d2\\f.txt", D), fmt("%s\\d2\\g.txt", D)), "%lu", GLE);
    for (int i = 0; i < READS; i++) if (i % 4 < 2) { const char *g = got(r[i], &o[i], (BYTE *)b[i], 3000); CHECK(!strcmp(g, " 4:f.txt 5:g.txt"), "watch %d:%s", i, g); }
    /* what was before is no news for one that comes later */
    touch(fmt("%s\\d2\\h.txt", D), CREATE_NEW, NULL);
    HANDLE late = folder(fmt("%s\\d2", D), &o[READS]);
    ask(late, &o[READS], FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, b[READS], sizeof b[READS]);
    const char *g = got(late, &o[READS], (BYTE *)b[READS], 200);
    CHECK(!strcmp(g, "nothing"), "%s", g);
    /* a folder leaves the tree and comes back, while others watch the same folders: its watch is still there, under the right name */
    static BYTE tb[65536]; OVERLAPPED to; char all[8000] = "";
    HANDLE t = folder(fmt("%s\\d3", D), &to);
    CreateDirectoryA(fmt("%s\\d3\\x", D), NULL);
    ask(t, &to, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME, tb, sizeof tb);
    for (int i = 0; i < 20; i++) {
        CHECK(MoveFileA(fmt("%s\\d3\\x", D), fmt("%s\\d4\\x", D)), "%lu", GLE);
        touch(fmt("%s\\d4\\x\\out%d", D, i), CREATE_NEW, NULL);
        CHECK(MoveFileA(fmt("%s\\d4\\x", D), fmt("%s\\d3\\x", D)), "%lu", GLE);
        touch(fmt("%s\\d3\\x\\in%d", D, i), CREATE_NEW, NULL);
    }
    while (!strstr(all, "in19")) {
        g = got(t, &to, tb, 3000);
        CHECK(g[0] == ' ', "%s after%s", g, all);
        if (g[0] != ' ' || strlen(all) + strlen(g) >= sizeof all) break;
        strcat(all, g); ask(t, &to, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME, tb, sizeof tb);
    }
    for (int i = 0; i < 20; i++) CHECK(strstr(all, fmt(" 1:x\\in%d", i)), "%d:%s", i, all);
    CHECK(!strstr(all, "\\\\"), "%s", all);
    CreateDirectoryA(fmt("%s\\d2\\sub", D), NULL);
    for (int i = 0; i < READS; i++) if (i % 4 >= 2) { g = got(r[i], &o[i], (BYTE *)b[i], 3000); CHECK(!strcmp(g, " 1:sub"), "watch %d:%s", i, g); }
}

/* ---- XDG_RUNTIME_DIR names a folder that is not there */
static BOOL listed(DWORD pid)
{
    PROCESSENTRY32 e = { sizeof e }; BOOL yes = FALSE;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    for (BOOL b = Process32First(s, &e); b; b = Process32Next(s, &e)) yes |= e.th32ProcessID == pid;
    CloseHandle(s);
    return yes;
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "", *arg = argc > 2 ? argv[2] : "";
    /* the children: PART NAME [SIZE] EVENT */
    const HANDLE ready = argc > 3 ? (HANDLE)(ULONG_PTR)strtoul(argv[argc - 1], NULL, 10) : NULL;
    if (!strcmp(part, "hold") || !strcmp(part, "holdend")) {
        hold(arg); SetEvent(ready);
        if (part[4]) ExitProcess(g_fail ? 1 : 7);
        Sleep(60000);
    }
    if (!strcmp(part, "alive")) { alive(arg); return g_fail; }
    if (!strcmp(part, "fill")) return (int)fill(arg, (DWORD)atoi(argv[3]));
    if (!strcmp(part, "keep")) { HANDLE h = OpenFileMappingA(FILE_MAP_WRITE, FALSE, arg); if (!h) return 1; SetEvent(ready); Sleep(60000); }
    if (!strcmp(part, "call")) { HANDLE h = OpenFileMappingA(FILE_MAP_WRITE | FILE_MAP_EXECUTE, FALSE, arg); return h ? (int)call_it(h, FALSE) : (int)GLE; }
    if (!strcmp(part, "wait")) { SetEvent(ready); Sleep(60000); }
    if (!strcmp(part, "spin")) { SetEvent(ready); return (int)spin(arg, argv[3]); }
    if (!strcmp(part, "listed")) return listed((DWORD)atoi(arg)) ? 0 : 3;

    D = arg;
    buf = VirtualAlloc(NULL, bufsize, MEM_COMMIT, PAGE_READWRITE);
    if (!strcmp(part, "left")) left();
    else if (!strcmp(part, "room")) room();
    else if (!strcmp(part, "noexec")) noexec();
    else if (!strcmp(part, "many")) many();
    else if (!strcmp(part, "race")) { race("-"); race(fmt("%s\\race.bin", D)); }
    else if (!strcmp(part, "racemem")) race("-");
    else if (!strcmp(part, "far")) far_away();
    else if (!strcmp(part, "unread")) unread();
    else if (!strcmp(part, "proc")) proc();
    else if (!strcmp(part, "lost") || !strcmp(part, "refused") || !strcmp(part, "notify")) { tops = atoi(argv[3]); subs = atoi(argv[4]); if (part[0] != 'n') lost(); else notify(); }
    else if (!strcmp(part, "nodir")) {
        HANDLE other = start("wait -");
        DWORD c = run(fmt("listed %lu", (unsigned long)GetProcessId(other)));
        CHECK(c == 0, "a program does not see another one that its parent started: %lu", (unsigned long)c);
        end_now(other);
    } else if (!strcmp(part, "nopidfd")) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char cmd[] = "cmd.exe /c exit";
        CHECK(!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_ACCESS_DENIED, "%lu", GLE);
    } else CHECK(0, "no part %s", part);
    if (!g_fail) printf("ENV RUNDIR %s OK\n", part);
    fflush(stdout);
    return g_fail != 0;
}
