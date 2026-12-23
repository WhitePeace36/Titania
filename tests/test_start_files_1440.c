/* What a start of a program costs and sees of its system32 files (PERF-6), for tests/start_files_1440.sh. Prints one line:
 * START ntdll=1 kernelbase=1 ... read=N: 1: /proc/self/maps names the DLL's system32 file at its image, 0: anonymous memory;
 * read: the bytes this process has read (rchar of /proc/self/io) when main begins.
 * images N: builds the system32 file of a small DLL N times, as the first start in a prefix does for each of them (PERF-22). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char text[1 << 20];
static int slurp(const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0, got;
    if (h == INVALID_HANDLE_VALUE) return 0;
    while (n < sizeof text - 1 && ReadFile(h, text + n, sizeof text - 1 - n, &got, NULL) && got) n += got;
    text[n] = 0;
    CloseHandle(h);
    return n != 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "images")) {
        typedef DWORD (WINAPI *write_t)(const char *, const char *);
        write_t image = (write_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaImageWriteTest");
        for (int i = 0; i < atoi(argv[2]); i++) if (!image || !image("C:\\small.dll", "utildll")) { printf("FAIL: image %d\n", i); return 1; }
        return 0;
    }
    if (argc == 4 && !strcmp(argv[3], "hold")) {   /* remote_state_1440 early: lives until the event argv[2] */
        HANDLE e = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        return e && WaitForSingleObject(e, 10000) == WAIT_OBJECT_0 ? 0 : 1;
    }
    static const char *const dll[] = { "ntdll", "kernelbase", "kernel32", "win32u", "user32", "gdi32" };
    char *r;
    if (!slurp("Z:\\proc\\self\\io") || !(r = strstr(text, "rchar: "))) { printf("FAIL: /proc/self/io\n"); return 1; }
    unsigned long long read = strtoull(r + 7, NULL, 10);
    /* user32 and gdi32 (and win32u with them) are imports: loaded before the program runs */
    if (!GetSystemMetrics(SM_CXSCREEN) || !GetStockObject(BLACK_BRUSH)) { printf("FAIL: user32, gdi32\n"); return 1; }
    if (!slurp("Z:\\proc\\self\\maps")) { printf("FAIL: /proc/self/maps\n"); return 1; }
    printf("START");
    for (int i = 0; i < 6; i++) {
        char file[32];
        unsigned long long base = (unsigned long long)(ULONG_PTR)GetModuleHandleA(dll[i]);
        int from_file = -1;
        sprintf(file, "/%s.dll", dll[i]);
        for (char *l = text, *e; base && (e = strchr(l, '\n')); l = e + 1) {
            char *end;
            unsigned long long lo = strtoull(l, &end, 16), hi = strtoull(end + 1, NULL, 16);
            *e = 0;
            if (base + 0x1000 >= lo && base + 0x1000 < hi) from_file = strlen(l) > strlen(file) && !strcmp(e - strlen(file), file);
            *e = '\n';
        }
        printf(" %s=%d", dll[i], from_file);
    }
    printf(" read=%llu\n", read);
    return 0;
}
