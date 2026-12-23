/* What Titania exports, for exports_diff.py. Build with x86_64-w64-mingw32-gcc / i686-w64-mingw32-gcc -O2, run in bwrap:
 *   titania exports_probe.exe Z:\\path\\q1440_exports_x64.tsv START STEP | tr -d '\r' > part
 * q1440_exports_<arch>.tsv: run1/ of raw.tar.zst. Every STEP-th DLL from START on, 3 parts because one process cannot hold
 * all of them. Rows: L dll module, E dll ordinal name forwarder (export directory), N/O dll name/ordinal and what
 * GetProcAddress gives. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
static const char *where(FARPROC p, char *b)
{
    HMODULE m = 0; char f[300];
    if (!p) return "NULL";
    if (!GetModuleHandleExA(6, (LPCSTR)p, &m)) return "nomodule";
    GetModuleFileNameA(m, f, sizeof f); char *s = strrchr(f, '\\'); s = s ? s + 1 : f;
    sprintf(b, "%s+%lx", s, (unsigned long)((char*)p - (char*)m)); return b;
}
int main(int c, char **v)
{
    FILE *f = fopen(v[1], "r"); char line[4096], cur[100] = ""; HMODULE h = 0; int k = -1, start = atoi(v[2]), step = atoi(v[3]), on = 0;
    char b[400];
    (void)c; SetErrorMode(0x8007); setvbuf(stdout, 0, _IOFBF, 1 << 16);
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *o = strchr(line, '\t'); *o++ = 0; char *n = strchr(o, '\t'); *n++ = 0; n[strcspn(n, "\t")] = 0;
        if (strcmp(cur, line)) {
            strcpy(cur, line); k++; on = k % step == start; h = 0;
            if (!on) continue;
            fprintf(stderr, "%s\n", cur);
            h = LoadLibraryA(cur);
            printf("L\t%s\t%s\n", cur, h ? where((FARPROC)h, b) : "NOLOAD");
            fflush(stdout);
            if (h) {
                BYTE *p = (BYTE *)h; IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(p + ((IMAGE_DOS_HEADER *)p)->e_lfanew);
                IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[0];
                if (d.Size) {
                    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(p + d.VirtualAddress);
                    DWORD *fn = (DWORD *)(p + e->AddressOfFunctions), *nm = (DWORD *)(p + e->AddressOfNames); WORD *od = (WORD *)(p + e->AddressOfNameOrdinals);
                    char **by = calloc(e->NumberOfFunctions + 1, sizeof *by);
                    for (DWORD i = 0; i < e->NumberOfNames; i++) {
                        DWORD r = fn[od[i]]; by[od[i]] = "";
                        printf("E\t%s\t%lu\t%s\t%s\n", cur, e->Base + od[i], (char *)p + nm[i], r >= d.VirtualAddress && r < d.VirtualAddress + d.Size ? (char *)p + r : "-");
                    }
                    for (DWORD i = 0; i < e->NumberOfFunctions; i++) if (fn[i] && !by[i])
                        printf("E\t%s\t%lu\t-\t%s\n", cur, e->Base + i, fn[i] >= d.VirtualAddress && fn[i] < d.VirtualAddress + d.Size ? (char *)p + fn[i] : "-");
                }
            }
        }
        if (!on || !h || *o == '-') continue;
        if (strcmp(n, "-")) printf("N\t%s\t%s\t%s\n", cur, n, where(GetProcAddress(h, n), b));
        printf("O\t%s\t%s\t%s\n", cur, o, where(GetProcAddress(h, (LPCSTR)(uintptr_t)atoi(o)), b));
    }
    printf("END\n"); fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 0);
}
