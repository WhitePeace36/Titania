/* Wave 1072 (AoE3:DE "Initialization Failed"): what a program says through ntdll's __wine_dbg_output reaches
 * TITANIA_LOG (src/unixlib.cpp: it went to stderr only, which Steam's log did not have), an unfinished line (no '\n')
 * comes out before the MessageBox line it explains (src/msgbox.cpp), and with TITANIA_DEBUG the box's line is followed
 * by the program's call chain (x64: "stack: ... wave_1072_dbglog_msgbox.exe+0x..."). The log is checked by
 * tests/run_tests.sh; this program only writes and shows the box (answered at once without a compositor). */
#include <stdio.h>
#include <windows.h>

typedef int (__cdecl *output_fn)(const char *);

int main(void)
{
    output_fn out = (output_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "__wine_dbg_output");
    if (!out) { printf("FAIL: no __wine_dbg_output\n"); return 1; }
    int fails = 0;
    if (out("wave1072: a full line\n") != 22) { printf("FAIL: full line\n"); fails++; }
    if (out(NULL) != 0) { printf("FAIL: NULL\n"); fails++; }
    if (out("wave1072: unfinished line") != 25) { printf("FAIL: unfinished line\n"); fails++; }
    int r = MessageBoxW(NULL, L"Initialization Failed", L"wave1072 box", MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxW %d (%lu)\n", r, GetLastError()); fails++; }
    printf("PTR %d\n", (int)sizeof(void *));
    if (!fails) printf("WAVE_1072 RAN\n");
    return fails;
}
