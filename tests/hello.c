#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
int main(int argc, char **argv) {
    printf("hello from PE: argc=%d argv0=%s\n", argc, argv[0]);
    for (int i = 1; i < argc; i++) printf("  arg[%d]=%s\n", i, argv[i]);
    printf("fmt: %5.2f|%-6s|%08x|%lld|%llu|%c|%p\n", 3.14159, "ab", 0xbeef, -1234567890123LL, 18446744073709551615ULL, 'Z', (void*)0x1234);
    char buf[64]; snprintf(buf, sizeof buf, "%s-%d", "snp", 42); puts(buf);
    char *p = malloc(100); strcpy(p, "heap ok"); puts(p); free(p);
    char env[256]; DWORD n = GetEnvironmentVariableA("HOME", env, sizeof env); printf("HOME len=%lu\n", n);
    SYSTEM_INFO si; GetSystemInfo(&si); printf("cpus=%lu page=%lu\n", si.dwNumberOfProcessors, si.dwPageSize);
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); printf("qpf=%lld\n", f.QuadPart);
    printf("tick>0: %d\n", GetTickCount64() > 0);
    HMODULE k = GetModuleHandleA("kernel32.dll"); printf("kernel32=%s GetProcAddress(Sleep)=%s missing=%p\n", k?"yes":"no", GetProcAddress(k,"Sleep")?"yes":"no", (void*)GetProcAddress(k,"NoSuchFunctionXYZ"));
    /* the Windows user (TITANIA_USERNAME; tests/steam_tool.sh checks steamuser under the Steam tool) */
    char un[64] = "?", prof[MAX_PATH] = "?"; DWORD unl = sizeof un;
    if (!GetUserNameA(un, &unl)) strcpy(un, "?");
    GetEnvironmentVariableA("USERPROFILE", prof, sizeof prof);
    printf("user=%s profile=%s\n", un, prof);
    return 7;
}
