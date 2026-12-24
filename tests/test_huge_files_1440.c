/*
 * What named objects and processes cost where the kernel gives files in memory (tmpfs) huge pages, and where a folder watch is closed
 * (batch HUGE-FILES). Started by huge_files_1440.sh: PART [FOLDER]. No Windows recording: memory, time and crashes.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())

static const char *name(const char *kind, int i)
{
    static char b[8][64]; static int n;
    char *r = b[n++ & 7];
    snprintf(r, 64, "%sHuge%s%d", strcmp(kind, "Pipe") ? "" : "\\\\.\\pipe\\", kind, i);
    return r;
}
/* one of each kind of name; which could not be made */
enum { EVENT, MUTEX, SEMAPHORE, TIMER, JOB, PIPE, KINDS };
static HANDLE make(int kind, int i)
{
    HANDLE h = NULL;
    SetLastError(0xDEAD);
    switch (kind) {
    case EVENT: h = CreateEventA(NULL, TRUE, FALSE, name("Event", i)); break;
    case MUTEX: h = CreateMutexA(NULL, FALSE, name("Mutex", i)); break;
    case SEMAPHORE: h = CreateSemaphoreA(NULL, 1, 2, name("Sem", i)); break;
    case TIMER: h = CreateWaitableTimerA(NULL, TRUE, name("Timer", i)); break;
    case JOB: h = CreateJobObjectA(NULL, name("Job", i)); break;
    case PIPE: h = CreateNamedPipeA(name("Pipe", i), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 4, 4096, 4096, 0, NULL); break;
    }
    return h == INVALID_HANDLE_VALUE ? NULL : h;
}
/* the script looks at the files now */
static void look(const char *what)
{
    char line[16];
    printf("LOOK %s\n", what); fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) CHECK(0, "the script is gone");
}

/* ---- a running child, every kind of name, a named section of a file and of the pagefile, a file open, one that is being deleted */
enum { BIG = 20000 };
static void names(void)
{
    enum { N = 10 };
    static HANDLE h[KINDS][N];
    for (int k = 0; k < KINDS; k++)
        for (int i = 0; i < N; i++) { h[k][i] = make(k, i); CHECK(h[k][i], "%d %d: %lu", k, i, GLE); }
    HANDLE pw = CreateNamedPipeA(name("Pipe", 50), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    char tmp[MAX_PATH], path[MAX_PATH], exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetTempPathA(sizeof tmp, tmp);
    GetTempFileNameA(tmp, "hgf", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 4096, "HugeFileSection"), s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, "HugeSection");
    CHECK(f != INVALID_HANDLE_VALUE && m && s, "%lu", GLE);
    char *p = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(p, "%lu", GLE);
    if (p) memset(p, 7, 8192);
    CHECK(DeleteFileA(path), "%lu", GLE);
    CHECK(GlobalAddAtomA("HugeAtom"), "%lu", GLE);

    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%lu", GLE);
    HANDLE up = CreateEventA(NULL, TRUE, FALSE, "HugeChildUp"), end = CreateEventA(NULL, TRUE, FALSE, "HugeChildEnd"), w[2] = { up, pi.hProcess };
    CHECK(WaitForMultipleObjects(2, w, FALSE, 20000) == 0);
    /* a write that waits in a file for its reader, a program of its own */
    static char big[BIG];
    OVERLAPPED ov = { .hEvent = CreateEventA(NULL, TRUE, FALSE, NULL) };
    memset(big, 'b', sizeof big);
    CHECK(!WriteFile(pw, big, sizeof big, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "%lu", GLE);
    look("names");
    /* they are what they were: small pages are the same file */
    HANDLE again = OpenEventA(EVENT_ALL_ACCESS, FALSE, name("Event", 3));
    CHECK(again && WaitForSingleObject(h[EVENT][3], 0) == WAIT_TIMEOUT && SetEvent(again) && WaitForSingleObject(h[EVENT][3], 0) == 0, "%lu", GLE);
    HANDLE c = CreateFileA(name("Pipe", 3), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n; char got[4] = "";
    CHECK(c != INVALID_HANDLE_VALUE && WriteFile(c, "abc", 4, &n, NULL) && ReadFile(h[PIPE][3], got, 4, &n, NULL) && !strcmp(got, "abc"), "%lu", GLE);
    DWORD code = 99;
    SetEvent(end);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == 0 && GetExitCodeProcess(pi.hProcess, &code) && !code, "the child read what was written: %lu", (unsigned long)code);
    CHECK(GetOverlappedResult(pw, &ov, &n, FALSE) && n == sizeof big, "%lu", GLE);
}
static int child(void)
{
    static char back[BIG];
    HANDLE end = CreateEventA(NULL, TRUE, FALSE, "HugeChildEnd"), pr = CreateFileA(name("Pipe", 50), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetEvent(CreateEventA(NULL, TRUE, FALSE, "HugeChildUp"));
    if (pr == INVALID_HANDLE_VALUE || WaitForSingleObject(end, 20000)) return 1;
    DWORD all = 0, n;
    while (all < BIG && ReadFile(pr, back + all, BIG - all, &n, NULL) && n) all += n;
    for (DWORD i = 0; i < all; i++) if (back[i] != 'b') return 2;
    return all == BIG ? 0 : 3;
}

/* the pipes that are listed: 1: HugePipe100, 2: HugePipe200, 4: another one of ours */
static int listed(void)
{
    WIN32_FIND_DATAA d;
    int r = 0;
    HANDLE h = FindFirstFileA("\\\\.\\pipe\\*", &d);
    CHECK(h != INVALID_HANDLE_VALUE, "%lu", GLE);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do if (!strncmp(d.cFileName, "HugePipe", 8)) r |= !strcmp(d.cFileName + 8, "100") ? 1 : !strcmp(d.cFileName + 8, "200") ? 2 : 4; while (FindNextFileA(h, &d));
    FindClose(h);
    return r;
}
/* ---- the folder of the names is full: each kind fails with an error, again and again, and works once there is room. No crash */
static void full(const char *dir)
{
    char path[MAX_PATH];
    static char block[65536];
    DWORD n;
    HANDLE h[KINDS];
    HANDLE before = make(EVENT, 100), pipe = make(PIPE, 100);
    CHECK(before && pipe, "%lu", GLE);
    snprintf(path, sizeof path, "%s\\filler", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "%lu", GLE);
    for (DWORD size = sizeof block; size >= 4096; size /= 2) while (WriteFile(f, block, size, &n, NULL) && n == size) { }
    for (int round = 0; round < 2; round++) {
        for (int k = 0; k < KINDS; k++) {
            h[k] = make(k, 200);
            DWORD e = GetLastError();
            CHECK(!h[k] && (e == ERROR_NOT_ENOUGH_MEMORY || e == ERROR_NO_SYSTEM_RESOURCES || e == ERROR_DISK_FULL), "kind %d: %p %lu", k, h[k], (unsigned long)e);
        }
        HANDLE c = CreateFileA(name("Pipe", 200), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "%lu", GLE);
        CHECK(listed() == 1, "HFR-1: after the calls that failed");
    }
    /* what a program leaves that is killed while it makes a pipe: the size without the pages */
    snprintf(path, sizeof path, "%s\\titania-pipes\\0123456789abcdef.ns", dir);
    HANDLE cut = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(cut != INVALID_HANDLE_VALUE && SetFilePointer(cut, 65536, NULL, FILE_BEGIN) == 65536 && SetEndOfFile(cut), "%lu", GLE);
    CloseHandle(cut);
    CHECK(listed() == 1, "HFR-1: with a file that has no pages");
    snprintf(path, sizeof path, "%s\\filler", dir);
    CHECK(SetEvent(before) && WaitForSingleObject(before, 0) == 0);
    CloseHandle(f);
    CHECK(DeleteFileA(path), "%lu", GLE);
    for (int k = 0; k < KINDS; k++) { h[k] = make(k, 200); CHECK(h[k] && GetLastError() != ERROR_ALREADY_EXISTS, "kind %d: %lu", k, GLE); }
    CHECK(listed() == 3);
}

/* ---- the runtime's own variables, which follow its file in memory: asked to be in small pages, whatever this kernel's setting is */
static void own(void)
{
    if (GetFileAttributesA("Z:\\sys\\kernel\\mm\\transparent_hugepage") == INVALID_FILE_ATTRIBUTES) return;   /* a kernel without them */
    FILE *f = fopen("Z:\\proc\\self\\smaps", "rb");
    CHECK(f, "smaps");
    if (!f) return;
    char line[600];
    unsigned long long lo, hi, next = 0, from = 0, first = 0;
    int kb = 0, rss = 0, huge = 0, n, is = 0;
    while (fgets(line, sizeof line, f)) {
        char w; int inode, at = 0;
        if (sscanf(line, "%llx-%llx %*c%c%*c%*c %*x %*s %d %n", &lo, &hi, &w, &inode, &at) == 4) {
            line[strcspn(line, "\r\n")] = 0;
            const size_t l = strlen(line);
            is = !inode && w == 'w' && lo == next;
            from = lo;
            if (is && !first) first = lo;
            if (is) kb += (int)((hi - lo) >> 10);
            next = is || (inode && l > 8 && !strcmp(line + l - 8, "/titania")) ? hi : 0;
        } else if (is && sscanf(line, "Rss: %d", &n) == 1) rss += n;
        else if (is && sscanf(line, "AnonHugePages: %d", &n) == 1) huge += n;
        else if (is && !strncmp(line, "VmFlags:", 8)) CHECK(strstr(line, " nh"), "%llx: %s", from, line);
    }
    fclose(f);
    printf("%d KB of variables, %d KB in use, %d KB of that in huge pages\n", kb, rss, huge);
    /* HFR-3: ld.so writes the first page before any of the runtime's code runs. Where that is the first of a huge page (1 start in 512) it is one */
    CHECK(kb > 8192 && (!huge || (huge == 2048 && first % (2 << 20) == 0)) && rss < kb / 4, "from %llx", first);
}

/* ---- CRS-5: one thread closes its watch of a folder, which the script makes last CLOSE_MS; the other goes on with its own */
static HANDLE closing;
static DWORD WINAPI closer(void *w) { SetEvent(closing); return FindCloseChangeNotification(w); }
static void watch(const char *dir, int close_ms)
{
    char other[MAX_PATH];
    snprintf(other, sizeof other, "%s\\sub", dir);
    CreateDirectoryA(other, NULL);
    HANDLE a = FindFirstChangeNotificationA(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME), b = FindFirstChangeNotificationA(other, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE, "%lu", GLE);
    closing = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, closer, a, 0, NULL);
    WaitForSingleObject(closing, INFINITE);
    ULONGLONG t0 = GetTickCount64(), longest = 0;
    int calls = 0;
    do {
        ULONGLONG t1 = GetTickCount64();
        CHECK(FindNextChangeNotification(b) || GetLastError() == 0, "%lu", GLE);
        t1 = GetTickCount64() - t1;
        if (t1 > longest) longest = t1;
        calls++;
        Sleep(1);
    } while (WaitForSingleObject(t, 0) == WAIT_TIMEOUT && GetTickCount64() - t0 < 10000);
    DWORD ok = 0;
    GetExitCodeThread(t, &ok);
    printf("close took %llu ms, the longest of %d other calls %llu ms\n", GetTickCount64() - t0, calls, longest);
    CHECK(ok == 1 && GetTickCount64() - t0 >= (ULONGLONG)close_ms, "the script did not hold the close up");
    CHECK(longest < (ULONGLONG)close_ms / 2, "%llu ms", longest);
    CHECK(FindCloseChangeNotification(b), "%lu", GLE);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "names";
    if (!strcmp(part, "child")) return child();
    if (!strcmp(part, "names")) names();
    else if (!strcmp(part, "full")) full(argv[2]);
    else if (!strcmp(part, "own")) own();
    else if (!strcmp(part, "watch")) watch(argv[2], atoi(argv[3]));
    else CHECK(0, "part %s", part);
    if (g_fail) printf("HUGE FILES %s: %d checks failed\n", part, g_fail);
    else printf("HUGE FILES %s OK\n", part);
    fflush(stdout);
    return g_fail != 0;
}
