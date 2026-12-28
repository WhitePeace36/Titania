/*
 * Regression test for Bodycam / EAC v1.9.0 Push 242 fixes:
 *  1) Makefile $(BUILD)/ntdll.so prerequisite + {x86_64,i386}-unix/ntdll.so hardlink refresh
 *  2) loader.cpp file_back_one_dll() fstatvfs(ST_NOEXEC) check replacing throwaway PROT_EXEC mmap probe
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(expr) do { \
    if (!(expr)) { \
        printf("FAIL line %d: %s\n", __LINE__, #expr); \
        fails++; \
    } \
} while (0)

#ifdef _WIN64
static char *read_maps(void)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD cap = 32768, len = 0, got = 0;
    char *buf = (char *)malloc(cap + 1);
    if (!buf) { CloseHandle(f); return NULL; }
    while (ReadFile(f, buf + len, cap - len, &got, NULL) && got > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap + 1);
            if (!nb) { free(buf); CloseHandle(f); return NULL; }
            buf = nb;
        }
    }
    CloseHandle(f);
    buf[len] = 0;
    return buf;
}

static int maps_has_dll(const char *maps, uintptr_t addr, const char *perm, const char *dll)
{
    size_t dlen = strlen(dll), plen = strlen(perm);
    for (const char *p = maps; p && *p; ) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        unsigned long long lo = 0, hi = 0;
        char pr[8] = "";
        if (sscanf(p, "%llx-%llx %7s", &lo, &hi, pr) == 3 &&
            (unsigned long long)addr >= lo && (unsigned long long)addr < hi) {
            if (strncmp(pr, perm, plen) != 0) return 0;
            if (len < dlen) return 0;
            for (size_t i = 0; i < dlen; i++) {
                char a = p[len - dlen + i], b = dll[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
                if (a != b) return 0;
            }
            return 1;
        }
        p = nl ? nl + 1 : NULL;
    }
    return 0;
}
#endif

int main(int argc, char **argv)
{
    int expect_noexec = (argc >= 2 && strcmp(argv[1], "--noexec") == 0);
    int expect_proton_hook = (argc >= 2 && strcmp(argv[1], "--proton-hook") == 0);
    (void)expect_noexec;
    (void)expect_proton_hook;
    setvbuf(stdout, NULL, _IONBF, 0);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    CHECK(k32 != NULL && kb != NULL && nt != NULL);

    DWORD (WINAPI *gcpid)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetCurrentProcessId");
    CHECK(gcpid != NULL && gcpid() == GetCurrentProcessId());

#ifdef _WIN64
    if (expect_proton_hook) {
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        if (got != (FARPROC)(uintptr_t)0x1440e08ULL)
            printf("  GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)\n", (void *)got);
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL);
        int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))GetProcAddress(nt, "NtYieldExecution") : NULL;
        int32_t yr = ny ? ny() : 0;
        if (yr != 0x1440E081)
            printf("  NtYieldExecution() = 0x%x (want 0x1440E081)\n", (unsigned)yr);
        CHECK(yr == 0x1440E081);
    }
    char *maps = read_maps();
    CHECK(maps != NULL);
    if (maps && k32 && kb && nt) {
        const struct { HMODULE h; const char *sfx; } mods[3] = {
            { nt,  "/ntdll.dll" },
            { kb,  "/kernelbase.dll" },
            { k32, "/kernel32.dll" },
        };
        for (int i = 0; i < 3; i++) {
            uintptr_t base = (uintptr_t)mods[i].h;
            int hdr_fb = maps_has_dll(maps, base, "r--", mods[i].sfx);
            int txt_fb = maps_has_dll(maps, base + 0x1000, "r-x", mods[i].sfx);
            if (expect_noexec) {
                CHECK(!hdr_fb && !txt_fb);
            } else {
                CHECK(hdr_fb && txt_fb);
            }
        }
    }
    free(maps);
#endif

    if (!fails) printf("TEST_BODYCAM_EAC_1440 OK\n");
    return fails ? 1 : 0;
}
