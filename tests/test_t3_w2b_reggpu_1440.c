/*
 * Regression helper for Tier 3 Wave 2 Batch 2B review finding #918 (K37 + REGSP-1):
 *   hold-noreg: calls GetLocalTime() (triggers tt_reg_zone_page -> map_gen(false))
 *               without ever loading the registry; waits on stdin EOF.
 *   hold-reg:   opens HKLM\Software (loads registry -> map_gen(true) LOCK_SH);
 *               waits on stdin EOF.
 *   write SUB:  creates HKLM\<SUB> Val=0x1234 and exits cleanly.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "hold-noreg")) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        puts("READY");
        fflush(stdout);
        getchar();
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "hold-reg")) {
        HKEY k = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k) != 0) return 2;
        puts("READY");
        fflush(stdout);
        getchar();
        RegCloseKey(k);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "write")) {
        const char *sub = argc > 2 ? argv[2] : "Software\\TTW2BNoReg";
        HKEY k = NULL;
        DWORD v = 0x1234;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) != 0) return 3;
        LONG r = RegSetValueExA(k, "Val", 0, REG_DWORD, (const BYTE *)&v, 4);
        RegCloseKey(k);
        return r == 0 ? 0 : 4;
    }
    return 1;
}
