/* Reads that games stream their data with: overlapped ReadFile of files, through io_uring.
 * argv: disk FILE   FILE (52 MB) is not in the page cache: a 4 MB read returns before anything of it was fetched from the disk,
 *                   and nothing is written to the buffer after CancelIoEx + result, CloseHandle or the end of the thread
 *       tmpfs       (working directory on tmpfs, which has no RWF_NOWAIT) an overlapped read is one read system call
 *       cancel A B  (two FIFOs, whose reads wait in io_uring) CancelIoEx of one file does not go through the requests of others; it finds exactly those it should
 *       refused     TITANIA_IO_URING=refuse (test hook: io_uring takes no request), TITANIA_TEST_IO_PAUSE=0,0,100: a thread
 *                   terminated during such a request leaves no OVERLAPPED pending
 *       full        TITANIA_IO_URING=always and a file size limit of 1 or 2 TB (ulimit -f): the write fails with ERROR_DISK_FULL
 * What a thread read and how often comes from /proc/thread-self/io, whatever the PC is doing. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MB (1u << 20)
#define PENDING ((ULONG_PTR)0x103)
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); } } while (0)
static ULONG_PTR status_of(const OVERLAPPED *ov) { return *(volatile const ULONG_PTR *)&ov->Internal; }

/* a counter of /proc/thread-self/io (all: of the process) */
static ULONGLONG io_count(const char *field, int all)
{
    char b[512];
    DWORD n = 0;
    HANDLE f = CreateFileA(all ? "Z:\\proc\\self\\io" : "Z:\\proc\\thread-self\\io", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, sizeof b - 1, &n, NULL) && n, "the counters");
    CloseHandle(f);
    b[n] = 0;
    char *p = strstr(b, field);
    CHECK(p != NULL, "no counter %s", field);
    return p ? strtoull(p + strlen(field) + 2, NULL, 10) : 0;
}

/* ---- disk ---- */
static const char *g_file;
static HANDLE open_file(void)
{
    HANDLE h = CreateFileA(g_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open %s", g_file);
    return h;
}
static void start_read(HANDLE h, BYTE *buf, OVERLAPPED *ov, int part)
{
    ov->Offset = (DWORD)(3 - part) * 16 * MB;   /* backwards and apart: the kernel has not read ahead */
    BOOL r = ReadFile(h, buf, 4 * MB, NULL, ov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING, "part %d: ReadFile = %d", part, r);
}
/* the request is over: it writes nothing more */
static void check_over(BYTE *buf, const OVERLAPPED *ov, const char *after)
{
    CHECK(status_of(ov) != PENDING, "still pending after %s", after);
    memset(buf, 0xA5, 4 * MB);
    Sleep(20);
    size_t i = 0;
    while (i < 4 * MB && buf[i] == 0xA5) i++;
    CHECK(i == 4 * MB, "byte %lu written after %s", (DWORD)i, after);
}
typedef struct { HANDLE h; BYTE *buf; OVERLAPPED ov; } Req;
static DWORD WINAPI read_and_end(void *p)
{
    Req *q = (Req *)p;
    start_read(q->h, q->buf, &q->ov, 3);
    return 0;
}
static void test_disk(void)
{
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *want = (BYTE *)VirtualAlloc(NULL, 4 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    OVERLAPPED ov = { 0 };
    DWORD n = 0;
    HANDLE h = open_file();
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(buf, 0, 4 * MB); memset(want, 0, 4 * MB);
    ULONGLONG all = io_count("read_bytes", 1), own = io_count("read_bytes", 0);
    start_read(h, buf, &ov, 0);
    own = io_count("read_bytes", 0) - own;
    CHECK(GetOverlappedResult(h, &ov, &n, TRUE) && n == 4 * MB, "result, %lu bytes", n);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0, "the event");
    all = io_count("read_bytes", 1) - all;
    printf("disk: %llu KB from the disk, %llu KB of it inside ReadFile\n", all >> 10, own >> 10);
    CHECK(all >= 2 * MB, "the file was in the page cache");
    CHECK(own == 0, "ReadFile fetched %llu KB from the disk before it returned", own >> 10);
    HANDLE s = CreateFileA(g_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(s, 48 * MB, NULL, FILE_BEGIN);
    CHECK(ReadFile(s, want, 4 * MB, &n, NULL) && n == 4 * MB && !memcmp(buf, want, 4 * MB), "the data");
    CloseHandle(s);

    ResetEvent(ov.hEvent);
    start_read(h, buf, &ov, 1);
    CancelIoEx(h, &ov);
    BOOL r = GetOverlappedResult(h, &ov, &n, TRUE);
    CHECK(r ? n == 4 * MB : GetLastError() == ERROR_OPERATION_ABORTED, "cancelled: %d, %lu bytes", r, n);
    check_over(buf, &ov, "CancelIoEx");

    start_read(h, buf, &ov, 2);
    CloseHandle(h);
    check_over(buf, &ov, "CloseHandle");

    Req q = { open_file(), buf, { 0 } };
    HANDLE t = CreateThread(NULL, 0, read_and_end, &q, 0, NULL);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the thread");
    check_over(buf, &q.ov, "the end of the thread");
    CloseHandle(t); CloseHandle(q.h); CloseHandle(ov.hEvent);
    VirtualFree(buf, 0, MEM_RELEASE); VirtualFree(want, 0, MEM_RELEASE);
}

/* ---- tmpfs ---- */
static void test_tmpfs(void)
{
    static BYTE data[64 * 1024], buf[64 * 1024];
    DWORD n = 0;
    for (size_t i = 0; i < sizeof data; i++) data[i] = (BYTE)(i * 7 + (i >> 8));
    HANDLE h = CreateFileA("stream.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK((WriteFile(h, data, sizeof data, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == sizeof data, "write");
    CHECK(ReadFile(h, buf, 4096, &n, &ov) && n == 4096, "the first read");   /* learns what file system it is */
    ULONGLONG a = io_count("syscr", 0), b = io_count("syscr", 0);
    for (DWORD i = 0; i < 16; i++) {
        ov.Offset = i * 4096;
        CHECK(ReadFile(h, buf + i * 4096, 4096, &n, &ov) && n == 4096, "read %lu", i);
    }
    ULONGLONG c = io_count("syscr", 0), reads = (c - b) - (b - a);
    printf("tmpfs: %llu read system calls for 16 reads\n", reads);
    CHECK(!memcmp(buf, data, sizeof data), "the data");
    CHECK(reads == 16, "%llu read system calls for 16 reads", reads);
    ov.Offset = sizeof data - 100;
    CHECK((ReadFile(h, buf, 4096, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 100, "at the end: %lu", n);
    ov.Offset = sizeof data;
    CHECK(!ReadFile(h, buf, 4096, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "behind the end");
    CHECK(!GetOverlappedResult(h, &ov, &n, TRUE) && GetLastError() == ERROR_HANDLE_EOF, "behind the end: the result");
    CloseHandle(h); CloseHandle(ov.hEvent);
}

/* ---- cancel ---- */
#define K 1000
static OVERLAPPED g_ov[2][K];
static BYTE g_buf[2][K][16];
static double quickest_cancel(HANDLE h)
{
    LARGE_INTEGER a, b, f;
    LONGLONG best = MAXLONGLONG;
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < 500; i++) {
        QueryPerformanceCounter(&a);
        BOOL r = CancelIoEx(h, NULL);
        QueryPerformanceCounter(&b);
        CHECK(!r && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx without a request = %d", r);
        if (b.QuadPart - a.QuadPart < best) best = b.QuadPart - a.QuadPart;
    }
    return (double)best * 1e6 / (double)f.QuadPart;
}
static int count_status(int p, ULONG_PTR st)
{
    int c = 0;
    for (int i = 0; i < K; i++) c += status_of(&g_ov[p][i]) == st;
    return c;
}
static void test_cancel(char **fifo)
{
    char tmp[MAX_PATH], name[MAX_PATH];
    HANDLE s[2];
    DWORD n = 0;
    GetTempPathA(sizeof tmp, tmp);
    GetTempFileNameA(tmp, "srd", 0, name);
    HANDLE f = CreateFileA(name, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open");
    double alone = quickest_cancel(f);
    for (int p = 0; p < 2; p++) {
        s[p] = CreateFileA(fifo[p], GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(s[p] != INVALID_HANDLE_VALUE, "open %s", fifo[p]);
        for (int i = 0; i < K; i++) {
            BOOL r = ReadFile(s[p], g_buf[p][i], 16, NULL, &g_ov[p][i]);
            CHECK(!r && GetLastError() == ERROR_IO_PENDING, "FIFO %d, read %d = %d", p, i, r);
        }
    }
    double among = quickest_cancel(f);
    printf("cancel: %.1f us, with %d requests of other files %.1f us\n", alone, 2 * K, among);
    /* the quickest of 500: goes through 2000 requests or does not, however busy the PC is */
    CHECK(among < alone + 2.0, "CancelIoEx of a file takes %.1f us instead of %.1f with requests of other files", among, alone);
    CHECK(CancelIoEx(s[0], &g_ov[0][123]) && status_of(&g_ov[0][123]) == 0xC0000120, "one request, status %lx", (DWORD)status_of(&g_ov[0][123]));
    CHECK(!CancelIoEx(s[0], &g_ov[0][123]) && GetLastError() == ERROR_NOT_FOUND, "the same again");
    CHECK(!CancelIoEx(s[1], &g_ov[0][124]) && GetLastError() == ERROR_NOT_FOUND, "a request of the other FIFO");
    CHECK(count_status(0, PENDING) == K - 1 && count_status(1, PENDING) == K, "others were cancelled too");
    CHECK(CancelIoEx(s[0], NULL), "all of a FIFO");
    CHECK(count_status(0, 0xC0000120) == K && count_status(1, PENDING) == K, "all of a FIFO: %d cancelled, %d of the other left", count_status(0, 0xC0000120), count_status(1, PENDING));
    OVERLAPPED w = { 0 };
    CHECK((WriteFile(s[1], "0123456789abcdef", 16, NULL, &w) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(s[1], &w, &n, TRUE) && n == 16, "write");
    for (int i = 0; i < 500 && !count_status(1, 0); i++) Sleep(10);
    CHECK(count_status(1, 0) == 1 && count_status(1, PENDING) == K - 1, "one read of the other FIFO ends");
    CloseHandle(s[1]);
    CHECK(count_status(1, PENDING) == 0, "%d requests left after CloseHandle", count_status(1, PENDING));
    CloseHandle(s[0]); CloseHandle(f);
}

/* ---- refused ---- */
static OVERLAPPED g_refused;
static HANDLE g_h;
static BOOL g_r;
static DWORD g_err;
static DWORD WINAPI refused_read(void *p)
{
    static BYTE b[64];
    (void)p;
    g_r = ReadFile(g_h, b, sizeof b, NULL, &g_refused);
    g_err = GetLastError();
    return 0;
}
static void test_refused(void)
{
    char tmp[MAX_PATH], name[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    GetTempFileNameA(tmp, "srd", 0, name);
    g_h = CreateFileA(name, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(g_h != INVALID_HANDLE_VALUE, "open");
    for (int stop = 0; stop < 2; stop++) {
        memset(&g_refused, 0, sizeof g_refused);
        HANDLE t = CreateThread(NULL, 0, refused_read, NULL, 0, NULL);
        if (stop) {
            while (status_of(&g_refused) != PENDING && WaitForSingleObject(t, 0) != WAIT_OBJECT_0) Sleep(1);   /* it is listed right after that, and pauses */
            Sleep(20);
            CHECK(status_of(&g_refused) == PENDING, "the request is not under way (hooks off?)");
            CHECK(TerminateThread(t, 7), "TerminateThread");
        }
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the thread");
        if (!stop) CHECK(!g_r && g_err == ERROR_NOT_ENOUGH_MEMORY, "ReadFile = %d, error %lu", g_r, g_err);
        CHECK(status_of(&g_refused) == 0xC000009A, "%s: the request's status is %lx", stop ? "terminated" : "refused", (DWORD)status_of(&g_refused));
        CloseHandle(t);
    }
    CloseHandle(g_h);
}

/* ---- full ---- */
static void test_full(void)
{
    char tmp[MAX_PATH], name[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    GetTempFileNameA(tmp, "srd", 0, name);
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OVERLAPPED ov = { 0 };
    DWORD n = 0;
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ov.OffsetHigh = 1024;   /* 4 TB; the limit is 1 TB (dash) or 2 TB (bash counts in 1024 bytes) */
    BOOL r = WriteFile(h, "x", 1, NULL, &ov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING, "WriteFile = %d", r);
    r = GetOverlappedResult(h, &ov, &n, TRUE);
    CHECK(!r && GetLastError() == ERROR_DISK_FULL && status_of(&ov) == 0xC000007F, "a write past the limit: %d, status %lx", r, (DWORD)status_of(&ov));
    CloseHandle(h); CloseHandle(ov.hEvent);
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    g_file = argc > 2 ? argv[2] : "";
    if (!strcmp(m, "disk")) test_disk();
    else if (!strcmp(m, "tmpfs")) test_tmpfs();
    else if (!strcmp(m, "cancel") && argc > 3) test_cancel(argv + 2);
    else if (!strcmp(m, "refused")) test_refused();
    else if (!strcmp(m, "full")) test_full();
    else CHECK(0, "no such part: '%s'", m);
    if (!fails) printf("TEST_STREAM_READS_1440 OK\n");
    return fails != 0;
}
