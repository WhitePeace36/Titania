/* Overlapped file read benchmark: random reads with Q requests in flight on a completion port.
 * usage: iobench.exe make FILE MIB        create the test file
 *        iobench.exe run FILE QD KIB [N]  N random reads of KIB KiB, QD in flight (default N 4096)
 * Evict the file from the page cache between runs for the cold numbers (the runner does it with
 * posix_fadvise(POSIX_FADV_DONTNEED) from the host). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static double now_us(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e6 / f.QuadPart; }

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "make")) {
        HANDLE f = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) return 1;
        static char blk[1 << 20];
        for (int i = 0; i < (int)sizeof blk; i++) blk[i] = (char)(i * 31);
        DWORD w;
        for (int i = 0; i < atoi(argv[3]); i++) { blk[0] = (char)i; WriteFile(f, blk, sizeof blk, &w, NULL); }
        CloseHandle(f);
        return 0;
    }
    if (argc < 5 || strcmp(argv[1], "run")) { printf("usage: iobench make FILE MIB | run FILE QD KIB [N]\n"); return 1; }
    int qd = atoi(argv[3]), kib = atoi(argv[4]), total = argc > 5 ? atoi(argv[5]) : 4096;
    if (qd < 1) qd = 1; if (qd > 256) qd = 256;
    HANDLE f = CreateFileA(argv[2], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    LARGE_INTEGER sz; GetFileSizeEx(f, &sz);
    ULONGLONG blocks = (ULONGLONG)sz.QuadPart / ((ULONGLONG)kib * 1024);
    HANDLE port = CreateIoCompletionPort(f, NULL, 1, 0);
    OVERLAPPED *ov = calloc(qd, sizeof *ov); char **buf = calloc(qd, sizeof *buf); double *t0 = calloc(qd, sizeof *t0);
    for (int i = 0; i < qd; i++) buf[i] = VirtualAlloc(NULL, (SIZE_T)kib * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned s = 12345;
    int issued = 0, completed = 0; double lat = 0, start = now_us();
    #define ISSUE(i) do { s = s * 1103515245u + 12345u; ULONGLONG blk = ((ULONGLONG)s << 16 ^ s) % blocks, off = blk * kib * 1024; \
        memset(&ov[i], 0, sizeof ov[i]); ov[i].Offset = (DWORD)off; ov[i].OffsetHigh = (DWORD)(off >> 32); t0[i] = now_us(); \
        if (!ReadFile(f, buf[i], kib * 1024, NULL, &ov[i]) && GetLastError() != ERROR_IO_PENDING) { printf("ReadFile failed %lu\n", GetLastError()); return 1; } \
        issued++; } while (0)
    for (int i = 0; i < qd && issued < total; i++) ISSUE(i);
    while (completed < total) {
        DWORD b; ULONG_PTR k; OVERLAPPED *o;
        if (!GetQueuedCompletionStatus(port, &b, &k, &o, 30000)) { printf("GQCS failed %lu\n", GetLastError()); return 1; }
        int i = (int)(o - ov);
        lat += now_us() - t0[i];
        completed++;
        if (issued < total) ISSUE(i);
    }
    double el = now_us() - start;
    printf("qd %3d  %4d KiB  %8.1f MB/s  %8.1f us/read avg latency  %7.0f IOPS\n", qd, kib, (double)total * kib / 1024.0 / (el / 1e6), lat / total, total / (el / 1e6));
    return 0;
}
