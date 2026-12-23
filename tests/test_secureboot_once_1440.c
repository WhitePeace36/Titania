/* The host's SecureBoot variable as the registry, NtQuerySystemInformation(145) and KUSER_SHARED_DATA report it. Run by
 * tests/secureboot_once.sh, which counts how often it is read. test_secureboot_once_1440.exe <expected 0|1> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

int main(int argc, char **argv)
{
    DWORD want = argc > 1 ? (DWORD)atoi(argv[1]) : 0, v = 9, l = 4;
    BYTE sb[2] = { 9, 9 };
    LONG (WINAPI *q)(int, void *, ULONG, ULONG *);
    *(FARPROC *)&q = GetProcAddress(GetModuleHandleA("ntdll"), "NtQuerySystemInformation");
    LONG r = RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled", RRF_RT_REG_DWORD, 0, &v, &l);
    CHECK(!r && v == want, "registry %ld value %lu", r, v);
    r = q(145 /* SystemSecureBootInformation */, sb, 2, 0);
    CHECK(!r && sb[0] == want && sb[1] == 1, "NtQuerySystemInformation %lx value %u, %u", r, sb[0], sb[1]);
    v = *(volatile DWORD *)0x7FFE02F0;   /* SharedDataFlags: DbgSecureBootEnabled */
    CHECK(((v >> 7) & 1) == want, "SharedDataFlags %lx", v);
    printf(fails ? "SECUREBOOT FAILED\n" : "SECUREBOOT OK\n");
    return fails ? 1 : 0;
}
