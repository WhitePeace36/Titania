/* which gdiplus.dll a program gets: Wine's/Proton's PE build first while the builtin lacks paths and regions (the
 * fake under TITANIA_WINE_DLLS answers 42), the builtin without one or under TITANIA_GDIPLUS=builtin (Ok, 0) */
#include <stdio.h>
#include <windows.h>
typedef struct { UINT32 v; void *cb; BOOL s1, s2; } input;
int main(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    int (WINAPI *start)(ULONG_PTR *, const input *, void *) = m ? (void *)GetProcAddress(m, "GdiplusStartup") : NULL;
    if (!start) { printf("FAIL: no gdiplus (%lu)\n", GetLastError()); return 1; }
    input in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    printf("GDIPLUS ORDER %d\n", start(&tok, &in, NULL));
    return 0;
}
