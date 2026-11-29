/* A DLL above the image cache threshold (src/loader.cpp): 2 MiB of read-only data, a table of
 * pointers into it (relocated when the DLL does not load at its preferred base), writable data
 * and code. */
#include <windows.h>

#define N (1 << 19)
static const unsigned int table[N] = {
#define R4(x) (x), (x) + 1, (x) + 2, (x) + 3
#define R16(x) R4(x), R4((x) + 4), R4((x) + 8), R4((x) + 12)
#define R64(x) R16(x), R16((x) + 16), R16((x) + 32), R16((x) + 48)
#define R256(x) R64(x), R64((x) + 64), R64((x) + 128), R64((x) + 192)
    R256(0x1000), R256(0x2000)   /* the rest stays zero: still part of the file's .rdata */
};
static const unsigned int *const pointers[4] = { &table[0], &table[100], &table[300], &table[N - 1] };
static int counter = 41;

__declspec(dllexport) unsigned int WINAPI img_value(int i) { return table[i]; }
__declspec(dllexport) const unsigned int *WINAPI img_pointer(int i) { return pointers[i]; }
__declspec(dllexport) const unsigned int *WINAPI img_table(void) { return table; }
__declspec(dllexport) int WINAPI img_bump(void) { return ++counter; }
__declspec(dllexport) unsigned int WINAPI img_checksum(void)
{
    unsigned int s = 0;
    for (int i = 0; i < N; i++) s = s * 31 + table[i];
    return s;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
